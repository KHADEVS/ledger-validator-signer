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
  is signed under the vector's fork version: it must verify under a domain made of the vector's root;
- DepositMessage, whose domain names no network. The release build puts the device's own key in a
  deposit and asks on the screen, so the vectors, other keys' deposits, go through a command that
  only the test build has;
- PayloadAttestationData, from Gloas on: the vote of the payload timeliness committee;
- ProposerPreferences, from Gloas on, each after its fee recipient and gas limit are approved with a
  press: the screen must show them;
- ExecutionPayloadEnvelope of Gloas. The daemon hashes its payload and its execution requests, and
  the app the envelope: the daemon's roots are first checked against the vectors of ExecutionPayload
  and ExecutionRequests. The app signs only an envelope whose payload the proposer built itself, so
  the envelopes of other builders, the most of the vectors, are signed through a command that only
  the test build has; the command of the release build must refuse them. The cases of a list at its
  limit and one over it come serialized only: they are read here, and the daemon must hash the
  first to its root and refuse the second.

A container that does not change from one fork to the next has the same vectors under each: a
vector is run once, and the forks it is published under are named. The device hashes with the
sizes of the mainnet preset. The vectors of the minimal preset are run where those sizes play no
part in the root, which leaves out its aggregates of Electra and Fulu, whose bit list has another limit.

SigningData has no duty of its own: every signature above is over one, made of the vector's root
and the duty's domain. The key of a signature is derived on the device, so the vectors that give
a private key (bls) cannot be run; each signature is verified here with py_ecc instead.

Environment: as run.py, and SPEC, the folder that holds tests/mainnet and tests/minimal (default:
data/consensus-specs). Without DAEMON, the envelopes are not run.
"""
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request

import yaml

import run
from run import (ATTEST, BAD_DUTY, BEFORE_ELECTRA, BEGIN, BLOCK, CONTRIBUTION, ELECTRA, END, ENVELOPE, EXIT, GLOAS,
                 PAYLOAD_ATTESTATION, PREFERENCES, RANDAO, RESET, SELF_BUILD, SET_FEE, SLASHABLE, SYNC_SELECTION,
                 TEST_DEPOSIT, TEST_ENVELOPE, WORK, Emulator, aggregate_root, attestation, bitlist_root, bls, check,
                 domain, header, le, merkle, pad, send_aggregate, sha, shown, signature_root, unhex)

RELEASE = "v1.7.0-beta.6"
ARCHIVES = {  # preset: SHA-256 of its archive in that release
    "mainnet": "196223aae66b96c35869c71e9f2d50c6c51e78777ad1bfc420ac0d54f3444ba3",
    "minimal": "bce53ba3eba3d15594b15bcb35b1cf7ae2b0650c8f9611e7aca2efd0ce5080f9",
}
SPEC = os.path.abspath(os.environ.get("SPEC", f"{run.DATA}/consensus-specs"))
CONTAINERS = ("AttestationData", "BeaconBlockHeader", "AggregateAndProof", "ContributionAndProof",
              "SyncAggregatorSelectionData", "VoluntaryExit", "ForkData", "DepositMessage", "PayloadAttestationData",
              "ProposerPreferences", "ExecutionPayloadEnvelope", "ExecutionPayload", "ExecutionRequests")
ORDER = ("phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas")
# How an aggregate is laid out in each fork. A fork that is not named here comes after Gloas.
LAYOUT = dict.fromkeys(ORDER[:5], BEFORE_ELECTRA)
LAYOUT.update(electra=ELECTRA, fulu=ELECTRA)
LAYOUT_NAME = {BEFORE_ELECTRA: " before Electra", ELECTRA: " since Electra", GLOAS: " since Gloas"}
# The duties are sent for one network and one fork version: any will do, the domain is made from them.
ROOT, VERSION = bytes(range(32)), b"\x05\0\0\0"
PROPOSER, ATTESTER, REVEAL, EXIT_DOMAIN, AGGREGATE = b"\0\0\0\0", b"\1\0\0\0", b"\2\0\0\0", b"\4\0\0\0", b"\6\0\0\0"
DEPOSIT_DOMAIN = b"\3\0\0\0"
SYNC_PROOF, SYNC_CONTRIBUTION = b"\x08\0\0\0", b"\x09\0\0\0"
BUILDER, PTC, PREFERRED = b"\x0b\0\0\0", b"\x0c\0\0\0", b"\x0d\0\0\0"
KEYS = 32  # the derived keys of the app
LIMIT_FILES = ("serialized.ssz_snappy", "meta.yaml")
# How the daemon's two containers are serialized: each field's size, None for one of variable size.
WITHDRAWAL = (("index", 8), ("validator_index", 8), ("address", 20), ("amount", 8))
PAYLOAD = (("parent_hash", 32), ("fee_recipient", 20), ("state_root", 32), ("receipts_root", 32), ("logs_bloom", 256),
           ("prev_randao", 32), ("block_number", 8), ("gas_limit", 8), ("gas_used", 8), ("timestamp", 8),
           ("extra_data", None), ("base_fee_per_gas", 32), ("block_hash", 32), ("transactions", None),
           ("withdrawals", None), ("blob_gas_used", 8), ("excess_blob_gas", 8), ("block_access_list", None),
           ("slot_number", 8))
REQUESTS = (  # the five lists of ExecutionRequests, and the fields of their elements
    ("deposits", (("pubkey", 48), ("withdrawal_credentials", 32), ("amount", 8), ("signature", 96), ("index", 8))),
    ("withdrawals", (("source_address", 20), ("validator_pubkey", 48), ("amount", 8))),
    ("consolidations", (("source_address", 20), ("source_pubkey", 48), ("target_pubkey", 48))),
    ("builder_deposits", (("pubkey", 48), ("withdrawal_credentials", 32), ("amount", 8), ("signature", 96))),
    ("builder_exits", (("source_address", 20), ("pubkey", 48))),
)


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
                    # The ssz_limit cases come serialized only, with no value.yaml.
                    wanted = (len(parts) == 8 and parts[:2] == ["tests", preset] and parts[3] == "ssz_static"
                              and parts[4] in CONTAINERS and (parts[7] in ("roots.yaml", "value.yaml") or
                                                              parts[5] == "ssz_limit" and parts[7] in LIMIT_FILES))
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


def vectors(container, layout=None, only=None):
    """The distinct vectors of a container, or of one layout of the aggregate, or of the forks in `only`:
    (value, root, preset), then the forks they are published under, and how many of the minimal preset
    its sizes leave out."""
    seen, forks, left_out = {}, [], 0
    for preset in ARCHIVES:
        for fork in forks_of(preset):
            if layout is not None and LAYOUT.get(fork, GLOAS) != layout:
                continue
            if only is not None and fork not in only:
                continue
            folders = sorted(f for f in glob.glob(f"{SPEC}/tests/{preset}/{fork}/ssz_static/{container}/*/*/")
                             if os.path.normpath(f).split(os.sep)[-2] != "ssz_limit")  # see limit_cases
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


def api_json(value):
    """A vector's value as the remote-signing API writes it: integers in decimal strings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, dict):
        return {k: api_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [api_json(v) for v in value]
    return value


def daemon_roots(exe, items):
    """The roots the daemon computes for {"ExecutionPayload": ...} and {"ExecutionRequests": ...}."""
    os.makedirs(WORK, exist_ok=True)
    with open(f"{WORK}/ssz-roots.json", "w") as out:
        json.dump(items, out)
    lines = subprocess.run([exe, "--ssz-roots", f"{WORK}/ssz-roots.json"], capture_output=True, text=True,
                           check=True).stdout.splitlines()
    assert len(lines) == len(items), (len(lines), len(items))
    return lines


def unsnappy(data):
    """Snappy's block format, the one of the vectors' serialized.ssz_snappy."""
    size, shift, at = 0, 0, 0
    while True:
        byte, at = data[at], at + 1
        size |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            break
    out = bytearray()
    while at < len(data):
        tag, at = data[at], at + 1
        if tag & 3 == 0:  # a literal: its length is in the tag, or in up to four bytes after it
            n = tag >> 2
            if n >= 60:
                n, at = int.from_bytes(data[at:at + n - 59], "little"), at + n - 59
            out += data[at:at + n + 1]
            at += n + 1
            continue
        if tag & 3 == 1:
            n, offset, at = (tag >> 2 & 7) + 4, (tag >> 5) << 8 | data[at], at + 1
        else:
            width = 2 if tag & 3 == 2 else 4
            n, offset, at = (tag >> 2) + 1, int.from_bytes(data[at:at + width], "little"), at + width
        start = len(out) - offset
        if offset >= n:
            out += out[start:start + n]
        else:  # the copy overlaps what it writes
            for i in range(n):
                out.append(out[start + i])
    if len(out) != size:
        raise ValueError(f"snappy: {len(out)} bytes, where the header says {size}")
    return bytes(out)


def ssz_fields(data, sizes):
    """A container's fields from its serialized form. A field of variable size (None) has an offset in
    the fixed part, and runs to the next one."""
    fields, variable, at = [], [], 0
    for size in sizes:
        if size is None:
            variable.append(len(fields))
            fields.append(int.from_bytes(data[at:at + 4], "little"))
            size = 4
        else:
            fields.append(data[at:at + size])
        at += size
    starts = [fields[i] for i in variable]
    if starts and starts[0] != at:
        raise ValueError(f"the first offset is {starts[0]}, the fixed part {at} bytes")
    for i, start, end in zip(variable, starts, starts[1:] + [len(data)]):
        fields[i] = data[start:end]
    return fields


def ssz_items(data, size):
    """A list's elements: of `size` bytes each, or of variable size (None), offsets first."""
    if size is not None:
        if len(data) % size:
            raise ValueError(f"{len(data)} bytes: not a whole number of elements of {size}")
        return [data[i:i + size] for i in range(0, len(data), size)]
    if not data:
        return []
    count = int.from_bytes(data[:4], "little") // 4
    offsets = list(struct.unpack_from(f"<{count}I", data)) + [len(data)]
    return [data[offsets[i]:offsets[i + 1]] for i in range(count)]


def element(data, layout):
    """A container of fixed fields as the API writes it: integers of 8 bytes in decimal, the rest in hex."""
    out, at = {}, 0
    for name, size in layout:
        piece, at = data[at:at + size], at + size
        out[name] = str(int.from_bytes(piece, "little")) if size == 8 else "0x" + piece.hex()
    return out


def decoded(container, data):
    """Gloas's ExecutionPayload or ExecutionRequests, from its serialized form to the API's JSON."""
    if container == "ExecutionRequests":
        lists = ssz_fields(data, [None] * len(REQUESTS))
        return {name: [element(item, layout) for item in ssz_items(raw, sum(size for _, size in layout))]
                for (name, layout), raw in zip(REQUESTS, lists)}
    out = {}
    for (name, size), raw in zip(PAYLOAD, ssz_fields(data, [size for _, size in PAYLOAD])):
        if name == "transactions":
            out[name] = ["0x" + t.hex() for t in ssz_items(raw, None)]
        elif name == "withdrawals":
            out[name] = [element(w, WITHDRAWAL) for w in ssz_items(raw, 44)]
        elif size == 8 or name == "base_fee_per_gas":  # the API writes a Uint256 in decimal too
            out[name] = str(int.from_bytes(raw, "little"))
        else:
            out[name] = "0x" + raw.hex()
    return out


def limit_cases(daemon):
    """The ssz_limit cases of the daemon's two containers: a list at its limit, and one element over.
    They come serialized only, and are read here. At the limit the daemon must hash the vector to its
    root; over it a list is not valid, and the daemon must refuse it. The device is built for the
    mainnet preset: the minimal preset's cases over its own, lower limits are left out."""
    for container in ("ExecutionPayload", "ExecutionRequests"):
        cases, left_out = [], 0
        for preset in ARCHIVES:
            for folder in sorted(glob.glob(f"{SPEC}/tests/{preset}/gloas/ssz_static/{container}/ssz_limit/*/")):
                valid = yaml.safe_load(open(folder + "meta.yaml"))["valid"]
                if not valid and preset != "mainnet":
                    left_out += 1
                    continue
                with open(folder + "serialized.ssz_snappy", "rb") as f:
                    value = decoded(container, unsnappy(f.read()))
                root = yaml.safe_load(open(folder + "roots.yaml"))["root"] if valid else None
                cases.append((f"{preset} {os.path.basename(os.path.normpath(folder))}", value, root))
        got = daemon_roots(daemon, [{container: value} for _, value, _ in cases])
        wrong, over = [], sum(1 for *_, root in cases if root is None)
        for (name, _, root), line in zip(cases, got):
            if root is None and not line.startswith("refused"):
                wrong.append(f"{name}: {line[:70]}, not refused")
            elif root is not None and line != root:
                wrong.append(f"{name}: {line[:70]}")
        check(f"{container} of Gloas, lists at their limit and over it: the {len(cases) - over} at the limit are "
              f"hashed by the daemon to their root, the {over} over it refused"
              + (f"; {left_out} over the minimal preset's limits left out" if left_out else ""),
              bool(cases) and over > 0 and not wrong, "; ".join(wrong[:6]))


def report(name, found, wrong, extra=""):
    cases, forks, left_out = found
    presets = ", ".join(f"{sum(1 for c in cases if c[2] == p)} of the {p} preset" for p in ARCHIVES)
    if left_out:
        extra += f"; the {left_out} of the minimal preset are hashed with its sizes"
    check(f"{name}: {len(cases)} vectors ({presets}), published under {' '.join(forks)}{extra}",
          bool(cases) and not wrong, "; ".join(wrong[:6]))


def payloads(device, daemon):
    """Gloas's payload envelopes: the daemon hashes the payload and the requests, the app the envelope.
    Returns the envelopes' roots and fields, for the controls."""
    emu, envelopes = device.emu, []
    for container in ("ExecutionPayload", "ExecutionRequests"):
        found = vectors(container, only=("gloas",))
        got = daemon_roots(daemon, [{container: api_json(v)} for v, _, _ in found[0]])
        wrong = [f"0x{root.hex()[:16]}: {line}" for (_, root, _), line in zip(found[0], got) if line != "0x" + root.hex()]
        report(f"{container} of Gloas, hashed by the daemon", found, wrong)
    limit_cases(daemon)
    found, wrong, own = vectors("ExecutionPayloadEnvelope", only=("gloas",)), [], 0
    parts = [{"ExecutionPayload": api_json(e["payload"])} for e, _, _ in found[0]]
    parts += [{"ExecutionRequests": api_json(e["execution_requests"])} for e, _, _ in found[0]]
    got = daemon_roots(daemon, parts)
    for i, (e, root, _) in enumerate(found[0]):
        fields = unhex(got[i]) + unhex(got[len(found[0]) + i]) + le(e["builder_index"])
        fields += unhex(e["beacon_block_root"]) + unhex(e["parent_beacon_block_root"])
        envelopes.append((root, fields))
        sig, sw = emu.send(TEST_ENVELOPE, header(7, VERSION, ROOT) + fields)
        if not device.signed(7, BUILDER, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
        sig, sw = emu.send(ENVELOPE, header(7, VERSION, ROOT) + fields)
        if int(e["builder_index"]) == SELF_BUILD:
            own += 1
            if not device.signed(7, BUILDER, root, sig, sw):
                wrong.append(f"0x{root.hex()[:16]}, built by its proposer: {sw:#06x}")
        elif sw != BAD_DUTY:
            wrong.append(f"0x{root.hex()[:16]}, of builder {e['builder_index']}: {sw:#06x}, not refused")
    report("ExecutionPayloadEnvelope of Gloas", found, wrong, f"; the payload and the requests hashed by the daemon, "
           f"the envelope by the app. {own} were built by their proposer and are signed as they are; the app "
           "refuses the others, another builder's, and a command of the test build signs them")
    return envelopes


def main():
    if "--fetch" in sys.argv:
        return fetch()
    check(f"vectors of consensus-specs {RELEASE} found under {SPEC}", bool(forks_of("mainnet")),
          "" if forks_of("mainnet") else "run it with --fetch first")
    # A fetch made before a container was added to CONTAINERS kept none of its cases.
    missing = [c for c in CONTAINERS if not glob.glob(f"{SPEC}/tests/mainnet/*/ssz_static/{c}")]
    check("every container has its vectors there", not missing,
          f"none of {', '.join(missing)}: run it with --fetch again" if missing else "")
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

    # A deposit's domain names no network: the genesis fork version and a zero genesis_validators_root.
    found, wrong, deposits, depositor = vectors("DepositMessage"), [], [], emu.pubkey(8)
    for m, root, _ in found[0]:
        message = unhex(m["pubkey"]) + unhex(m["withdrawal_credentials"]) + le(m["amount"])
        sig, sw = emu.send(TEST_DEPOSIT, header(8, VERSION, ROOT) + message)
        deposits.append((root, sig))
        if sw != 0x9000 or not bls.Verify(depositor, sha(root, domain(DEPOSIT_DOMAIN, VERSION, bytes(32))), sig):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("DepositMessage", found, wrong, "; other keys' deposits, through a command of the test build")

    found, wrong = vectors("PayloadAttestationData"), []
    for m, root, _ in found[0]:
        flags = bytes([int(m["payload_present"]), int(m["blob_data_available"])])
        sig, sw = emu.send(PAYLOAD_ATTESTATION, header(5, VERSION, ROOT) + unhex(m["beacon_block_root"]) + le(m["slot"]) + flags)
        if not device.signed(5, PTC, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("PayloadAttestationData", found, wrong)

    found, wrong = vectors("ProposerPreferences"), []
    for m, root, _ in found[0]:
        fee, gas = unhex(m["fee_recipient"]), le(m["target_gas_limit"])
        emu.write(SET_FEE, fee + gas)
        seen = emu.choose("Approve")
        if (emu.answer()[1] != 0x9000 or shown(seen, "Recipient").lower() != "0x" + fee.hex()
                or shown(seen, "Gas limit") != str(m["target_gas_limit"])):
            wrong.append(f"0x{root.hex()[:16]}: the screen showed {seen}")
            continue
        duty = header(6, VERSION, ROOT) + unhex(m["dependent_root"]) + le(m["proposal_slot"]) + le(m["validator_index"])
        sig, sw = emu.send(PREFERENCES, duty + fee + gas)
        if not device.signed(6, PREFERRED, root, sig, sw):
            wrong.append(f"0x{root.hex()[:16]}: {sw:#06x}")
    report("ProposerPreferences", found, wrong, "; the fee recipient and gas limit of each were approved on the "
           "screen first, which showed them")

    envelopes, daemon = [], os.environ.get("DAEMON")
    if not daemon:
        print("skip the payload envelopes: DAEMON is not set, and the daemon hashes their payload")
    else:
        envelopes = payloads(device, daemon)

    # What the checks above would let through if they looked at nothing.
    (key, _, sig), (_, other, _) = blocks[0], blocks[1]
    check("a block's signature does not verify over another vector's root",
          not device.verifies(key, PROPOSER, other, sig))
    (_, sig), (other, _) = reveals[0], reveals[1]
    check("a reveal signed for one network does not verify under another vector's root",
          not bls.Verify(public, sha(pad(epoch), REVEAL + other[:28]), sig))
    (root, sig), (other, _) = deposits[0], deposits[1]
    check("a deposit's signature does not verify over another vector's root, nor under a domain that names the network",
          not bls.Verify(depositor, sha(other, domain(DEPOSIT_DOMAIN, VERSION, bytes(32))), sig)
          and not bls.Verify(depositor, sha(root, domain(DEPOSIT_DOMAIN, VERSION, ROOT)), sig))
    if envelopes:
        (_, fields), (other, _) = envelopes[0], envelopes[1]
        sig, sw = emu.send(TEST_ENVELOPE, header(7, VERSION, ROOT) + fields)
        check("an envelope's signature does not verify over another vector's root",
              sw == 0x9000 and not device.verifies(7, BUILDER, other, sig), hex(sw))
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
