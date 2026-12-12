"""Runs the consensus-specs test vectors through a TEST_BUILD=1 build in the Speculos emulator:
the ssz_static cases of every container the device hashes. The app is given a vector's fields as
a duty, and its signature must verify over the vector's root under that duty's domain. The root
the device computed is then the published one.

    python tests/spec.py --fetch    downloads the vectors (two archives, 1.4 GB) and keeps those cases
    python tests/spec.py            runs them

- AttestationData, as a vote. A vote whose source is after its target is refused by the app, and
  many random vectors are such votes: those must be refused. Each vector is also given inside an
  aggregate, where the app refuses nothing, and must be hashed to its root there;
- BeaconBlockHeader, as a block;
- AggregateAndProof, in the layout of its fork: before Electra, since Electra, since Gloas;
- ContributionAndProof and SyncAggregatorSelectionData, from Altair on;
- VoluntaryExit, with a press each time: the screen must show the vector's validator and epoch;
- ForkData, the network's part of every domain. The app takes a network only from a person, so each
  vector's genesis root is enabled with a press, the screen must show it in full, and a RANDAO reveal
  is signed under the vector's fork version: it must verify under a domain made of the vector's root.

A container that does not change from one fork to the next has the same vectors under each: a
vector is run once, and the forks it is published under are named. The device hashes with the
sizes of the mainnet preset. The vectors of the minimal preset are run where those sizes play no
part in the root, which leaves out its aggregates of Electra and Fulu, whose bit list has another limit.

SigningData has no duty of its own: every signature above is over one, made of the vector's root
and the duty's domain. The key of a signature is derived on the device, so the vectors that give
a private key (bls) cannot be run; each signature is verified here with py_ecc instead.

Environment: as run.py, and SPEC, the folder that holds tests/mainnet and tests/minimal (default:
data/consensus-specs).
"""
import glob
import hashlib
import os
import shutil
import sys
import tarfile
import urllib.request

import yaml

import run
from run import (ATTEST, BEFORE_ELECTRA, BEGIN, BLOCK, CONTRIBUTION, ELECTRA, END, EXIT, GLOAS, RANDAO, RESET,
                 SLASHABLE, SYNC_SELECTION, Emulator, aggregate_root, attestation, bitlist_root, bls, check, domain,
                 header, le, merkle, pad, send_aggregate, sha, shown, signature_root, unhex)

RELEASE = "v1.7.0-beta.6"
ARCHIVES = {  # preset: SHA-256 of its archive in that release
    "mainnet": "196223aae66b96c35869c71e9f2d50c6c51e78777ad1bfc420ac0d54f3444ba3",
    "minimal": "bce53ba3eba3d15594b15bcb35b1cf7ae2b0650c8f9611e7aca2efd0ce5080f9",
}
SPEC = os.path.abspath(os.environ.get("SPEC", f"{run.DATA}/consensus-specs"))
CONTAINERS = ("AttestationData", "BeaconBlockHeader", "AggregateAndProof", "ContributionAndProof",
              "SyncAggregatorSelectionData", "VoluntaryExit", "ForkData")
ORDER = ("phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas")
# How an aggregate is laid out in each fork. A fork that is not named here comes after Gloas.
LAYOUT = dict.fromkeys(ORDER[:5], BEFORE_ELECTRA)
LAYOUT.update(electra=ELECTRA, fulu=ELECTRA)
LAYOUT_NAME = {BEFORE_ELECTRA: " before Electra", ELECTRA: " since Electra", GLOAS: " since Gloas"}
# The duties are sent for one network and one fork version: any will do, the domain is made from them.
ROOT, VERSION = bytes(range(32)), b"\x05\0\0\0"
PROPOSER, ATTESTER, REVEAL, EXIT_DOMAIN, AGGREGATE = b"\0\0\0\0", b"\1\0\0\0", b"\2\0\0\0", b"\4\0\0\0", b"\6\0\0\0"
SYNC_PROOF, SYNC_CONTRIBUTION = b"\x08\0\0\0", b"\x09\0\0\0"
KEYS = 32  # the derived keys of the app


def fetch():
    """Reads each archive as it comes and keeps the cases of CONTAINERS, once its hash is the one written here."""
    fresh = SPEC + ".new"
    shutil.rmtree(fresh, ignore_errors=True)

    class Hashed:
        def __init__(self, raw):
            self.raw, self.seen = raw, hashlib.sha256()

        def read(self, n=-1):
            data = self.raw.read(n)
            self.seen.update(data)
            return data

    for preset, expected in ARCHIVES.items():
        url, kept = f"https://github.com/ethereum/consensus-specs/releases/download/{RELEASE}/{preset}.tar.gz", 0
        with urllib.request.urlopen(url, timeout=120) as raw:
            source = Hashed(raw)
            with tarfile.open(fileobj=source, mode="r|gz") as archive:
                for member in archive:
                    parts = member.name.split("/")
                    wanted = (len(parts) == 8 and parts[:2] == ["tests", preset] and parts[3] == "ssz_static"
                              and parts[4] in CONTAINERS and parts[7] in ("roots.yaml", "value.yaml"))
                    if not wanted or not member.isfile() or any(p in ("", ".", "..") for p in parts):
                        continue
                    target = os.path.join(fresh, *parts)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as out:
                        out.write(archive.extractfile(member).read())
                    kept += 1
            while source.read(1 << 20):
                pass
        if source.seen.hexdigest() != expected:
            shutil.rmtree(fresh, ignore_errors=True)
            raise SystemExit(f"{url}: SHA-256 {source.seen.hexdigest()}, not the one written here. Nothing was kept.")
        print(f"{RELEASE} {preset}: {kept} files kept", flush=True)
    shutil.rmtree(SPEC, ignore_errors=True)
    os.rename(fresh, SPEC)


def forks_of(preset):
    found = [os.path.basename(f) for f in glob.glob(f"{SPEC}/tests/{preset}/*")]
    return [f for f in ORDER if f in found] + sorted(f for f in found if f not in ORDER)


def vectors(container, layout=None):
    """The distinct vectors of a container, or of one layout of the aggregate: (value, root, preset), then
    the forks they are published under, and how many of the minimal preset its sizes leave out."""
    seen, forks, left_out = {}, [], 0
    for preset in ARCHIVES:
        for fork in forks_of(preset):
            if layout is not None and LAYOUT.get(fork, GLOAS) != layout:
                continue
            folders = sorted(glob.glob(f"{SPEC}/tests/{preset}/{fork}/ssz_static/{container}/*/*/"))
            if folders and fork not in forks:
                forks.append(fork)
            if preset == "minimal" and layout == ELECTRA:
                left_out = max(left_out, len(folders))
                continue
            for folder in folders:
                root = unhex(yaml.safe_load(open(folder + "roots.yaml"))["root"])
                if root not in seen:
                    seen[root] = (yaml.safe_load(open(folder + "value.yaml")), root, preset)
    return list(seen.values()), forks, left_out


def data_of(a):
    return attestation(a["slot"], a["index"], unhex(a["beacon_block_root"]), a["source"]["epoch"],
                       unhex(a["source"]["root"]), a["target"]["epoch"], unhex(a["target"]["root"]))


def parts_of(m, layout):
    """An aggregate's fields as send_aggregate takes them. The minimal preset has 4 committees: 4 bits of 64."""
    g = m["aggregate"]
    return (layout, int(m["aggregator_index"]), data_of(g["data"]), unhex(g["aggregation_bits"]),
            unhex(g.get("committee_bits", "0x")).ljust(8, b"\0"), unhex(g["signature"]), unhex(m["selection_proof"]))


class Device:
    """The app, its keys taken in turn: a vote or a block always finds a key with no record."""

    def __init__(self):
        self.emu, self.turn, self.keys = Emulator(), 0, {}
        assert self.emu.enable(ROOT)[0] == 0x9000

    def key(self):
        if self.turn % KEYS == 0:
            assert self.emu.send(RESET)[1] == 0x9000
        self.turn += 1
        return (self.turn - 1) % KEYS

    def verifies(self, key, kind, root, sig):
        if key not in self.keys:
            self.keys[key] = self.emu.pubkey(key)
        return bls.Verify(self.keys[key], sha(root, domain(kind, VERSION, ROOT)), sig)

    def signed(self, key, kind, root, sig, sw):
        return sw == 0x9000 and self.verifies(key, kind, root, sig)


def report(name, found, wrong, extra=""):
    cases, forks, left_out = found
    presets = ", ".join(f"{sum(1 for c in cases if c[2] == p)} of the {p} preset" for p in ARCHIVES)
    if left_out:
        extra += f"; the {left_out} of the minimal preset are hashed with its sizes"
    check(f"{name}: {len(cases)} vectors ({presets}), published under {' '.join(forks)}{extra}",
          bool(cases) and not wrong, "; ".join(wrong[:6]))


def main():
    if "--fetch" in sys.argv:
        return fetch()
    check(f"vectors of consensus-specs {RELEASE} found under {SPEC}", bool(forks_of("mainnet")),
          "" if forks_of("mainnet") else "run it with --fetch first")
    if run.FAILED:
        return True
    device = Device()
    emu = device.emu

    found, wrong, refused = vectors("AttestationData"), [], 0
    nothing = bytes(96)  # an aggregate of nobody: an empty bit list, no signature, no proof
    for a, root, _ in found[0]:
        key = device.key()
        sig, sw = emu.send(ATTEST, header(key, VERSION, ROOT) + data_of(a))
        if int(a["source"]["epoch"]) > int(a["target"]["epoch"]):
            refused += 1
            ok = sw == SLASHABLE
        else:
            ok = device.signed(key, ATTESTER, root, sig, sw)
        if not ok:
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
        # The same data inside an aggregate, where the app has no rule to refuse it by. The aggregate's
        # root is built here on the vector's: the signature verifies only if the device found the same.
        aggregate = merkle([bitlist_root(b"\1", 2048), root, signature_root(nothing)], 4)
        around = merkle([pad(le(0)), aggregate, signature_root(nothing)], 4)
        sig, sw = send_aggregate(emu, 0, VERSION, ROOT, BEFORE_ELECTRA, 0, data_of(a), b"\1", bytes(8), nothing, nothing)
        if not device.signed(0, AGGREGATE, around, sig, sw):
            wrong.append(f"0x{root.hex()[:16]} inside an aggregate: {sw:#06x}")
    report("AttestationData", found, wrong, f"; as votes {refused} of them are refused, their source being after "
           "their target, and each is hashed again inside an aggregate, where nothing is refused")

    found, wrong, blocks = vectors("BeaconBlockHeader"), [], []
    for h, root, _ in found[0]:
        key = device.key()
        body = le(h["slot"]) + le(h["proposer_index"])
        body += unhex(h["parent_root"]) + unhex(h["state_root"]) + unhex(h["body_root"])
        sig, sw = emu.send(BLOCK, header(key, VERSION, ROOT) + body)
        blocks.append((key, root, sig))
        if not device.signed(key, PROPOSER, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("BeaconBlockHeader", found, wrong)

    aggregates = {}
    for layout in (BEFORE_ELECTRA, ELECTRA, GLOAS):
        found, wrong = vectors("AggregateAndProof", layout), []
        aggregates[layout] = found[0]
        for m, root, _ in found[0]:
            parts = parts_of(m, layout)
            if aggregate_root(*parts, VERSION, ROOT) != sha(root, domain(AGGREGATE, VERSION, ROOT)):
                wrong.append(f"0x{root.hex()[:16]}: the root computed by run.py is not the vector's")
            sig, sw = send_aggregate(emu, 0, VERSION, ROOT, *parts)
            if not device.signed(0, AGGREGATE, root, sig, sw):
                wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}, {len(parts[3])} bytes of bits")
        report("AggregateAndProof" + LAYOUT_NAME[layout], found, wrong)

    found, wrong = vectors("ContributionAndProof"), []
    for m, root, _ in found[0]:
        c = m["contribution"]
        start = header(1, VERSION, ROOT) + CONTRIBUTION + le(m["aggregator_index"]) + le(c["slot"])
        # The minimal preset has 8 seats in a subcommittee where mainnet has 128: fewer bits, the same chunk.
        start += unhex(c["beacon_block_root"]) + le(c["subcommittee_index"]) + unhex(c["aggregation_bits"]).ljust(16, b"\0")
        sig, sw = emu.send(BEGIN, start)
        if sw == 0x9000:
            sig, sw = emu.send(END, unhex(c["signature"]) + unhex(m["selection_proof"]))
        if not device.signed(1, SYNC_CONTRIBUTION, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("ContributionAndProof", found, wrong)

    found, wrong = vectors("SyncAggregatorSelectionData"), []
    for m, root, _ in found[0]:
        sig, sw = emu.send(SYNC_SELECTION, header(2, VERSION, ROOT) + le(m["slot"]) + le(m["subcommittee_index"]))
        if not device.signed(2, SYNC_PROOF, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("SyncAggregatorSelectionData", found, wrong)

    found, wrong = vectors("VoluntaryExit"), []
    for m, root, _ in found[0]:
        emu.write(EXIT, header(3, VERSION, ROOT) + le(m["epoch"]) + le(m["validator_index"]))
        seen = emu.choose("Approve")
        sig, sw = emu.answer()
        if shown(seen, "Validator") != str(m["validator_index"]) or shown(seen, "Epoch") != str(m["epoch"]):
            wrong.append(f"0x{root.hex()[:16]}: the screen showed {seen}")
        if not device.signed(3, EXIT_DOMAIN, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("VoluntaryExit", found, wrong, "; each was shown on the screen")

    found, wrong, reveals, epoch = vectors("ForkData"), [], [], le(7)
    public = emu.pubkey(4)
    for m, root, _ in found[0]:
        version, network = unhex(m["current_version"]), unhex(m["genesis_validators_root"])
        sw, seen = emu.enable(network)
        if sw != 0x9000 or shown(seen, "Network").lower() != "0x" + network.hex():
            wrong.append(f"0x{root.hex()[:16]}: enabling it gave {sw:#06x}, the screen showed {seen}")
            continue
        sig, sw = emu.send(RANDAO, header(4, version, network) + epoch)
        reveals.append((root, sig))
        if sw != 0x9000 or not bls.Verify(public, sha(pad(epoch), REVEAL + root[:28]), sig):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("ForkData", found, wrong, "; each network was enabled on the screen, which showed its root in full")
    assert emu.enable(ROOT)[0] == 0x9000

    # What the checks above would let through if they looked at nothing.
    (key, _, sig), (_, other, _) = blocks[0], blocks[1]
    check("a block's signature does not verify over another vector's root",
          not device.verifies(key, PROPOSER, other, sig))
    (_, sig), (other, _) = reveals[0], reveals[1]
    check("a reveal signed for one network does not verify under another vector's root",
          not bls.Verify(public, sha(pad(epoch), REVEAL + other[:28]), sig))
    for layout, wrong_layout in ((ELECTRA, BEFORE_ELECTRA), (GLOAS, ELECTRA)):
        m, root, _ = min(aggregates[layout], key=lambda c: len(c[0]["aggregate"]["aggregation_bits"]))
        sig, sw = send_aggregate(emu, 0, VERSION, ROOT, *parts_of(m, wrong_layout))
        check(f"an aggregate{LAYOUT_NAME[layout]}, hashed as one{LAYOUT_NAME[wrong_layout]}, does not verify over its root",
              sw == 0x9000 and not device.verifies(0, AGGREGATE, root, sig), hex(sw))

    print(f"\n{'FAILED: ' + ', '.join(run.FAILED) if run.FAILED else 'ALL PASSED'}")
    return bool(run.FAILED)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for left in Emulator.running:
            left.proc.kill()
