"""EIP-3076 files between the daemon and the slashing-protection commands of validator clients,
both ways, with the app in the emulator: Lighthouse's and Lodestar's, and Teku's, Prysm's and
Nimbus's and Web3Signer's when their paths are given.

1. A derived key signs votes and blocks, and the daemon exports its record as an EIP-3076 file, for
   Hoodi. Each client's command imports that file, and its own export of it holds the same highest
   source, target and block slot.
2. Given RUN, a run that has ended and whose signer was the app in the emulator, with the
   emulator's own recovery phrase: the files that the run's validator clients kept start the same
   keys on a fresh install. The screen shows the highest numbers of each file, and the device
   refuses a vote at the file's highest target and a block at its highest slot, and signs the
   next vote. A client is taken if RUN holds its folder: vc-lighthouse, vc-lodestar, vc-teku,
   vc-prysm or vc-nimbus. devnet/run.sh leaves the first two. Web3Signer is not run there.

Lodestar's command asks a beacon node for the network's genesis: a stand-in answers on
127.0.0.1:9597, beside the node of devnet/run.sh on 9596. The emulator takes the ports of run.py,
so nothing else may hold them.

  LIGHTHOUSE=... LODESTAR=... [TEKU=... PRYSM=... NIMBUS=...] [WEB3SIGNER=... WEB3SIGNER_DB=...]
  DAEMON=... python tests/interop.py [RUN]

Environment: as for run.py (APP, SPECULOS, WORK, DAEMON), and LIGHTHOUSE, LODESTAR, TEKU, PRYSM,
NIMBUS and WEB3SIGNER, the paths of the clients' binaries (Teku's and Web3Signer's need Java, found
as their scripts find it: JAVA_HOME or the path; Prysm's is its validator binary; Nimbus's is its
beacon node, whose slashingdb command reads and writes its validator client's database).
Web3Signer keeps its record in PostgreSQL: WEB3SIGNER_DB is the JDBC URL of an empty database with
Web3Signer's migrations applied, user and password in the URL. For RUN, the network's settings are
read from devnet/params.sh."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading

import run

HERE = os.path.dirname(os.path.abspath(__file__))
DEVNET = os.path.join(HERE, "..", "devnet")
FOLDER = f"{run.WORK}-interop"
STAND_IN = "127.0.0.1:9597"
HOODI_VERSION, HOODI_TIME = "0x10000910", "1742213400"


class Genesis(http.server.BaseHTTPRequestHandler):
    """A beacon node that knows only the genesis of the network in `answer`."""
    answer = {}

    def do_GET(self):
        if self.path.startswith("/eth/v1/beacon/genesis"):
            body, code = {"data": Genesis.answer}, 200
        else:
            body, code = {"code": 404, "message": "only the genesis here"}, 404
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *args):
        pass


def sh(args):
    """A command's success, and the last lines it wrote. Lodestar takes every variable whose name
    starts with LODESTAR for one of its options, and refuses LODESTAR itself: it is left out."""
    env = {name: value for name, value in os.environ.items() if name != "LODESTAR"}
    done = subprocess.run(args, capture_output=True, text=True, timeout=300, env=env)
    tail = (done.stdout + done.stderr).strip().splitlines()[-4:]
    return done.returncode == 0, "\n    ".join(tail)


# The clients, and where a run keeps each one's database.
FOLDERS = {"Lighthouse": "vc-lighthouse", "Lodestar": "vc-lodestar", "Teku": "vc-teku", "Prysm": "vc-prysm/data",
           "Nimbus": "vc-nimbus", "Web3Signer": "web3signer"}


def given():
    """The clients whose paths are given."""
    return [client for client in FOLDERS if os.environ.get(client.upper())]


class Clients:
    """The clients' slashing-protection commands, for one network. Teku's, Prysm's and
    Web3Signer's need none: they take the network from the file. Nimbus's needs one to import, and
    none to export."""

    def __init__(self, lighthouse_network, lodestar_network, nimbus_network=()):
        self.lighthouse_network, self.lodestar_network = lighthouse_network, lodestar_network
        self.nimbus_network = list(nimbus_network)

    def run(self, client, command, datadir, file):
        if client == "Lighthouse":
            # Lighthouse creates its database in the validators' folder, and not that folder.
            os.makedirs(f"{datadir}/validators", exist_ok=True)
            return sh([os.environ["LIGHTHOUSE"], "account", "validator", "slashing-protection", command,
                       *self.lighthouse_network, "--datadir", datadir, file])
        if client == "Teku":
            where = "--from" if command == "import" else "--to"
            return sh([os.environ["TEKU"], "slashing-protection", command, f"--data-path={datadir}", f"{where}={file}"])
        if client == "Web3Signer":
            # Its record is the database, whatever the folder.
            where = "--from" if command == "import" else "--to"
            return sh([os.environ["WEB3SIGNER"], "eth2", f"--slashing-protection-db-url={os.environ['WEB3SIGNER_DB']}",
                       command, f"{where}={file}"])
        if client == "Nimbus":
            return sh([os.environ["NIMBUS"], "slashingdb", command, f"--data-dir={datadir}", *self.nimbus_network, file])
        if client == "Prysm":
            args = [os.environ["PRYSM"], "slashing-protection-history", command, "--accept-terms-of-use",
                    f"--datadir={datadir}"]
            if command == "import":
                return sh(args + [f"--slashing-protection-json-file={file}"])
            # Prysm writes its export in a folder, under a name of its own.
            folder = f"{file}.d"
            os.makedirs(folder, exist_ok=True)
            ok, said = sh(args + [f"--slashing-protection-export-dir={folder}"])
            written = [name for name in os.listdir(folder) if name.endswith(".json")]
            if ok and len(written) == 1:
                shutil.copy(f"{folder}/{written[0]}", file)
                return True, said
            return False, f"{said}\n    written: {written}"
        return sh([os.environ["LODESTAR"], "validator", "slashing-protection", command, *self.lodestar_network,
                   "--dataDir", datadir, "--file", file, "--beaconNodes", f"http://{STAND_IN}",
                   "--logFile", "none"])


def highest(file, pubkey):
    """The highest source, target and block slot of a file for a key, computed here, and how many
    votes and blocks it holds for the key."""
    votes, blocks = [], []
    for entry in json.load(open(file))["data"]:
        if entry["pubkey"].lower() == "0x" + pubkey.hex():
            votes += [(int(v["source_epoch"]), int(v["target_epoch"])) for v in entry.get("signed_attestations", [])]
            blocks += [int(b["slot"]) for b in entry.get("signed_blocks", [])]
    return (max((s for s, _ in votes), default=None), max((t for _, t in votes), default=None),
            max(blocks, default=None), len(votes), len(blocks))


def block(key, root, slot):
    return run.header(key, b"\0\0\0\1", root) + run.le(slot) + run.le(0) + bytes(96)


def daemon_file_taken_by_clients():
    root, key = run.HOODI, 6
    Genesis.answer = {"genesis_time": HOODI_TIME, "genesis_validators_root": "0x" + root.hex(),
                      "genesis_fork_version": HOODI_VERSION}
    clients = Clients(["--network", "hoodi"], ["--network", "hoodi"], ["--network=hoodi"])
    emu = run.Emulator(started=False)
    assert emu.enable(root)[0] == 0x9000
    pubkey = emu.pubkey(key)
    code, _, err, _ = run.tool(emu, ["--start-new-key", str(key)])
    assert code == 0, err
    for source, target in ((3, 4), (4, 5), (5, 7)):
        assert emu.send(run.ATTEST, run.vote(key, root, source, target))[1] == 0x9000
    for slot in (40, 77):
        assert emu.send(run.BLOCK, block(key, root, slot))[1] == 0x9000
    name = f"{FOLDER}/key{key}"
    code, _, err, _ = run.tool(emu, ["--export-record", str(key), "--to", name])
    emu.stop()
    ours = highest(name + ".json", pubkey)
    run.check("interop: the daemon's file holds the key's highest vote and block, one of each",
              code == 0 and ours == (5, 7, 77, 1, 1), f"{err} {ours}")
    for client in given():
        db = f"{FOLDER}/{client.lower()}-db"
        os.makedirs(db, exist_ok=True)
        ok, said = clients.run(client, "import", db, name + ".json")
        run.check(f"interop: {client}'s command imports the daemon's file", ok, said)
        again = f"{FOLDER}/{client.lower()}-again.json"
        ok, said = clients.run(client, "export", db, again)
        back = highest(again, pubkey) if ok else None
        run.check(f"interop: {client}'s own export of it holds the same highest vote and block",
                  back is not None and back[:3] == ours[:3], f"{said} {back}")


def run_files_start_keys(run_dir):
    look = subprocess.run([sys.executable, f"{DEVNET}/genesis.py", "look", f"{run_dir}/genesis.ssz"],
                          capture_output=True, text=True, check=True).stdout
    root_hex = next(line.split()[1] for line in look.splitlines() if line.startswith("genesis_validators_root"))
    root = bytes.fromhex(root_hex[2:])
    params = subprocess.run(["bash", "-c", f'. "{DEVNET}/params.sh" && printf %s "$PARAMS"'],
                            capture_output=True, text=True, check=True).stdout.split()
    Genesis.answer = {"genesis_time": "0", "genesis_validators_root": root_hex, "genesis_fork_version": "0x10000d1d"}
    clients = Clients(["--testnet-dir", f"{run_dir}/lighthouse-testnet"], ["--network", "dev", *params])
    files = {}
    for client in given():
        if not os.path.isdir(f"{run_dir}/{FOLDERS[client]}"):
            continue
        db = f"{FOLDER}/{client.lower()}-run"
        shutil.copytree(f"{run_dir}/{FOLDERS[client]}", db)
        ok, said = clients.run(client, "export", db, f"{db}.json")
        run.check(f"interop: {client}'s client wrote its file of the run", ok, said)
        if ok:
            files[client] = f"{db}.json"
    for client, file in files.items():
        # A fresh install for each client's file: two clients may have run the same keys.
        emu = run.Emulator(started=False)
        assert emu.enable(root)[0] == 0x9000
        keys = {emu.pubkey(key): key for key in range(32)}
        held = sorted({keys[bytes.fromhex(e["pubkey"][2:])] for e in json.load(open(file))["data"]
                       if bytes.fromhex(e["pubkey"][2:]) in keys})
        run.check(f"interop: {client}'s file holds keys of this device", held != [], file)
        for key in held:
            pubkey = emu.pubkey(key)
            source, target, slot, n_votes, n_blocks = highest(file, pubkey)
            code, _, err, seen = run.tool(emu, ["--start-key", str(key), "--from", file])
            votes = f"source{source},target{target}" if target is not None else "nonesigned"
            blocks = f"slot{slot}" if slot is not None else "nonesigned"
            run.check(f"interop: key {key} starts from {client}'s file ({n_votes} votes, {n_blocks} blocks), "
                      f"the screen showing its highest numbers",
                      code == 0 and seen and seen[0] == "Start key / from a floor"
                      and run.plain(run.shown(seen, "Votes")) == votes
                      and run.plain(run.shown(seen, "Blocks")) == blocks, f"{err} {seen}")
            if target is not None:
                run.check(f"interop: key {key} refuses a vote at the file's highest target, and signs the next",
                          emu.send(run.ATTEST, run.vote(key, root, source, target))[1] == run.SLASHABLE
                          and emu.send(run.ATTEST, run.vote(key, root, target, target + 1))[1] == 0x9000)
            if slot is not None:
                run.check(f"interop: key {key} refuses a block at the file's highest slot",
                          emu.send(run.BLOCK, block(key, root, slot))[1] == run.SLASHABLE)
        emu.stop()


def main():
    for name in ("DAEMON", "LIGHTHOUSE", "LODESTAR"):
        if not os.environ.get(name):
            raise SystemExit(f"give the path of {name}")
    shutil.rmtree(FOLDER, ignore_errors=True)
    os.makedirs(FOLDER)
    host, port = STAND_IN.split(":")
    server = http.server.ThreadingHTTPServer((host, int(port)), Genesis)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        daemon_file_taken_by_clients()
        if len(sys.argv) > 1:
            run_files_start_keys(os.path.abspath(sys.argv[1]))
    finally:
        server.shutdown()
    print(f"\n{'FAILED: ' + ', '.join(run.FAILED) if run.FAILED else 'ALL PASSED'}")
    return bool(run.FAILED)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for left in run.Emulator.running:
            left.proc.kill()
