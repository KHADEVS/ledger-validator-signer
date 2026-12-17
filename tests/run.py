"""Runs a TEST_BUILD=1 build in the Speculos emulator. No real device, no real key.
With --release, checks instead that a release build has no test command.

- enabling: the screen names the network, and the host cannot swap it during the approval;
- remote-signing API examples, every duty that has a published signingRoot: the signature must verify against it;
- aggregates of every size, checked against a signing root computed here;
- exits and deposits (a press each time, the deposit's withdrawal credentials on the screen; a
  question left a minute is answered no) and builder registrations (only for the approved fee
  recipient);
- Gloas: payload timeliness votes, the envelope of a payload the validator built itself (and no
  other builder's), and a proposer's preferences (only for the approved fee recipient and gas limit);
- EIP-3076 interchange tests, minimal strategy: every accept and refuse must match;
- 2-of-3 threshold: two partial signatures give the group's signature;
- several keys in turn: each signs with its own key, also once the keys are kept in memory;
- import of key shares, encrypted to the device and approved on its screen: what is tampered with
  is refused, the record starts where the import says, and three slots sign as 2 of 3;
- the replacement of a device in a 2-of-3 set, with four devices: the order that is safe, and why;
- restart: the slashing record and the imported shares survive a power cycle;
- a write to flash cut by a power loss: the page being written is left unreadable, and the record
  is the one before the write; a key with no copy of its record left signs no vote and no block;
- a key derived on the device, across an update that empties the app: it signs nothing until a
  press starts it, the export of its record stops it, and only its own export starts it again;
  through the daemon, that export is written as an EIP-3076 file, and a key starts from the floor
  of such a file, refused when it is another network's;
- the daemon: the same API examples over HTTP, with the device behind it; an exit is signed with
  Capella's fork version (EIP-7044), whatever fork the request carries; an aggregate that names no
  fork, as Lighthouse sends it, is hashed Gloas's way under Gloas's fork version, Electra's before;
  requests that wait for the device go a block first, and one whose client left is not signed.

Environment: APP (the .elf), SPECULOS (the command), DATA (see fetch.sh), WORK (a scratch folder),
DAEMON (the daemon's binary; without it, the daemon is not tested), STOP_AT_FIRST_FAILURE (any
value: the suite stops at the first check that fails, which is all the fault runner needs).
"""
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import yaml
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from py_ecc.bls import G2ProofOfPossession as bls
from py_ecc.bls.g2_primitives import G1_to_pubkey, G2_to_signature, signature_to_G2
from py_ecc.optimized_bls12_381 import G1, add, curve_order, multiply

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.abspath(os.environ.get("APP", f"{HERE}/../build/nanos2/bin/app.elf"))
DATA = os.path.abspath(os.environ.get("DATA", f"{HERE}/data"))
WORK = os.path.abspath(os.environ.get("WORK", f"{tempfile.gettempdir()}/validator-signer"))
SPECULOS = os.environ.get("SPECULOS", "speculos")

DENIED, BAD_LENGTH, UNKNOWN_COMMAND = 0x6985, 0x6A87, 0x6D00
SLASHABLE, NOT_ENABLED, BAD_KEY, BAD_DUTY, SETTING = 0xB101, 0xB102, 0xB103, 0xB105, 0xB106
PUBKEY, ENABLE, ATTEST, BLOCK, MARK, IMPORT, RESET, SHARE = 0x06, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26
AGGREGATION_SLOT, RANDAO, SYNC_MESSAGE, SYNC_SELECTION = 0x27, 0x28, 0x29, 0x2A
BEGIN, BITS, END, EXIT, SET_FEE, REGISTRATION = 0x2C, 0x2D, 0x2E, 0x30, 0x31, 0x32
GET_IMPORT_KEY, IMPORT_SHARE, BAD_IMPORT = 0x33, 0x34, 0xB107
START, EXPORT, RECORD, NOT_STARTED, STOPPED, UNREADABLE = 0x35, 0x36, 0x37, 0xB108, 0xB109, 0xB10A
UNANSWERED = 0xB10B
PAYLOAD_ATTESTATION, ENVELOPE, PREFERENCES, TEST_ENVELOPE = 0x38, 0x39, 0x3A, 0x3F
DEPOSIT, TEST_DEPOSIT = 0x3B, 0x3E
SELF_BUILD = 2**64 - 1  # BUILDER_INDEX_SELF_BUILD: the proposer built the payload itself
PAGE = 512  # a flash page of the Nano S Plus
# A recovery phrase that is not the emulator's own: the test phrase of BIP-39.
OTHER_PHRASE = "abandon " * 11 + "about"
SLOT = 32  # key numbers from here up are the slots of imported shares
CONTRIBUTION = b"\2"
BEFORE_ELECTRA, ELECTRA, GLOAS = 0, 1, 3  # how an aggregate is laid out and hashed
MAINNET = bytes.fromhex("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
HOODI = bytes.fromhex("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f")
SEPOLIA = bytes.fromhex("d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078")
# The app's first screen: as usual, or once derived keys have lost their states to a cut write.
NEED_RECORDS = "Keys need their / records back"
HOME = ("is ready", NEED_RECORDS)


class Emulator:
    running = []

    def __init__(self, fresh=True, number=0, started=True, phrase=None):
        """`number`: several devices at once, each with its own ports and its own memory.
        `started`: a new device has its derived keys started at once, by the reset command of a
        test build. Without it they wait for a press each, as in a release build.
        `phrase`: another recovery phrase than the emulator's own."""
        self.work = WORK if number == 0 else f"{WORK}-{number}"
        self.apdu, self.api = 9999 - number, f"http://127.0.0.1:{5000 + number}"
        if fresh:
            shutil.rmtree(self.work, ignore_errors=True)
        os.makedirs(self.work, exist_ok=True)
        args = [SPECULOS, "--display", "headless", "--model", "nanosp", "--apdu-port", str(self.apdu),
                "--api-port", str(5000 + number), "--save-nvram"] + ([] if fresh else ["--load-nvram"])
        args += ["--seed", phrase] if phrase else []
        self.log = open(f"{self.work}/speculos.log", "a")
        self.proc = subprocess.Popen(args + [APP], cwd=self.work, stdout=self.log, stderr=self.log)
        Emulator.running.append(self)
        for _ in range(80):
            time.sleep(0.25)
            if self.proc.poll() is not None:
                raise SystemExit(f"the emulator stopped, see {self.work}/speculos.log")
            try:
                self.sock = socket.create_connection(("127.0.0.1", self.apdu), timeout=60)
                self.screen()
                if fresh and started:
                    self.send(RESET)
                return
            except OSError:
                continue
        raise SystemExit("the emulator did not start")

    def stop(self):
        self.sock.close()
        self.proc.terminate()
        self.proc.wait(20)
        if self in Emulator.running:
            Emulator.running.remove(self)

    def read(self, n):
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise SystemExit("the emulator closed the connection")
            out += chunk
        return out

    def write(self, ins, data=b""):
        apdu = bytes([0xE0, ins, 0, 0, len(data)]) + data
        self.sock.sendall(struct.pack(">I", len(apdu)) + apdu)

    def answer(self):
        size = struct.unpack(">I", self.read(4))[0]
        body = self.read(size + 2)
        return body[:-2], struct.unpack(">H", body[-2:])[0]

    def send(self, ins, data=b""):
        self.write(ins, data)
        return self.answer()

    def press(self, which):
        req = urllib.request.Request(f"{self.api}/button/{which}", method="POST",
                                     data=json.dumps({"action": "press-and-release"}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).read()

    def screen(self):
        raw = urllib.request.urlopen(f"{self.api}/events?currentscreenonly=true", timeout=10).read()
        return " / ".join(e["text"] for e in json.loads(raw)["events"])

    def wait_screen(self, text, seconds=2):
        """The screen once it shows text, or one of a tuple of texts, or as it is after seconds: the
        app draws its next screen just after it answers, a tenth of a second later in the emulator."""
        end = time.monotonic() + seconds
        texts = text if isinstance(text, tuple) else (text,)
        while True:
            shown = self.screen()
            if any(t in shown for t in texts) or time.monotonic() > end:
                return shown
            time.sleep(0.1)

    def choose(self, choice):
        """Scrolls right until the choice is on screen, then presses both buttons."""
        seen = []
        for _ in range(15):
            time.sleep(0.15)
            seen.append(self.screen())
            if choice in seen[-1]:
                self.press("both")
                return seen
            self.press("right")
        raise SystemExit(f"{choice} never shown: {seen}")

    def enable(self, genesis_root, choice="Approve"):
        self.write(ENABLE, genesis_root)
        seen = self.choose(choice)
        return self.answer()[1], seen

    def pubkey(self, key):
        data, sw = self.send(PUBKEY, struct.pack(">I", key))
        assert sw == 0x9000, hex(sw)
        return data


def unhex(text):
    return bytes.fromhex(text[2:])


def shown(seen, title):
    """A field of an approval, its pages put back together."""
    return "".join(s.split(" / ", 1)[1].replace(" / ", "") for s in seen if s.startswith(title))


def le(v):
    return struct.pack("<Q", int(v))


def fnv1a(data):
    """The app's check over a record and over the states of the derived keys."""
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def header(key, version, root):
    return struct.pack(">I", key) + version + root


def attestation(slot, index, block, source, source_root, target, target_root):
    return le(slot) + le(index) + block + le(source) + source_root + le(target) + target_root


def vote(key, root, source, target):
    zero = bytes(32)
    return header(key, b"\0\0\0\1", root) + attestation(0, 0, secrets.token_bytes(32), source, zero, target, zero)


FAILED = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)
    if not ok:
        FAILED.append(name)
        if os.environ.get("STOP_AT_FIRST_FAILURE"):
            raise SystemExit(1)


def test_enable(emu):
    root = secrets.token_bytes(32)
    duty = vote(0, root, 0, 1)
    check("refused before being enabled", emu.send(ATTEST, duty)[1] == NOT_ENABLED)
    sw, seen = emu.enable(root, "Reject")
    check("the user can reject", sw == DENIED)
    check("still refused after a reject", emu.send(ATTEST, duty)[1] == NOT_ENABLED)
    sw, seen = emu.enable(root)
    text = "".join(s.split(" / ", 1)[1].replace(" / ", "") for s in seen if s.startswith("Network"))
    check("an unknown network is shown in full", text.lower() == "0x" + root.hex(), text)
    check("the user can enable", sw == 0x9000)
    check("another network is refused", emu.send(ATTEST, vote(0, secrets.token_bytes(32), 0, 1))[1] == NOT_ENABLED)
    check("an unknown key is refused", emu.send(ATTEST, struct.pack(">I", 36) + duty[4:])[1] == BAD_KEY)
    check("an empty slot is refused", emu.send(ATTEST, struct.pack(">I", SLOT) + duty[4:])[1] == BAD_KEY)
    check("a short command is refused", emu.send(ATTEST, duty[:-1])[1] == BAD_LENGTH)
    check("signed without a press", emu.send(ATTEST, duty)[1] == 0x9000)
    check("the same target is refused", emu.send(ATTEST, duty)[1] == SLASHABLE)
    check("a root given by the host is never signed",
          emu.send(0x08, struct.pack(">I", 0) + secrets.token_bytes(32))[1] == UNKNOWN_COMMAND)
    for name, known in (("Mainnet", MAINNET), ("Hoodi", HOODI), ("Sepolia", SEPOLIA)):
        seen = emu.enable(known)[1]
        check(f"{name} is shown by name", f"Network / {name}" in seen, str(seen[1:-1]))


def test_swap_during_approval(emu):
    """The host sends a second network while the user looks at the first one."""
    shown, swapped = secrets.token_bytes(32), secrets.token_bytes(32)
    emu.write(ENABLE, shown)
    time.sleep(0.6)
    second = emu.send(ENABLE, swapped)[1]
    seen = emu.choose("Approve")
    final = emu.answer()[1]
    text = "".join(s.split(" / ", 1)[1].replace(" / ", "") for s in seen if s.startswith("Network"))
    check("a second command during the approval is refused", second != 0x9000 and final == 0x9000, hex(second))
    check("the screen still shows the first network", text.lower() == "0x" + shown.hex())
    check("the network shown is the one enabled", emu.send(ATTEST, vote(9, shown, 0, 1))[1] == 0x9000)
    check("the network swapped in is not", emu.send(ATTEST, vote(9, swapped, 0, 2))[1] == NOT_ENABLED)


# --- signing roots computed here, apart from the device -------------------------------------------

def sha(x, y=b""):
    return hashlib.sha256(x + y).digest()


def pad(x):
    return x + bytes(32 - len(x))


def merkle(chunks, leaves):
    """Root of a tree of `leaves` chunks (a power of two), the missing ones being zero."""
    layer, zero = list(chunks), bytes(32)
    for _ in range((leaves - 1).bit_length()):
        if len(layer) % 2:
            layer.append(zero)
        layer = [sha(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        zero = sha(zero, zero)
    return layer[0] if layer else zero


def progressive(chunks, leaves=1):
    """EIP-7916: a chain of subtrees of 1, 4, 16... chunks."""
    if not chunks:
        return bytes(32)
    return sha(merkle(chunks[:leaves], leaves), progressive(chunks[leaves:], leaves * 4))


def bitlist_root(serialized, limit):
    """`limit` in bits, or None for the progressive bit list of Gloas."""
    top = serialized[-1].bit_length() - 1
    length = 8 * (len(serialized) - 1) + top
    data = (serialized[:-1] + bytes([serialized[-1] & ~(1 << top)]))[:(length + 7) // 8]
    chunks = [pad(data[i:i + 32]) for i in range(0, len(data), 32)]
    return sha(merkle(chunks, limit // 256) if limit else progressive(chunks), length.to_bytes(32, "little"))


def signature_root(sig):
    return merkle([sig[:32], sig[32:64], sig[64:]], 4)


def data_root(body):
    """AttestationData, as sent to the device: slot, index, block root, source, target."""
    return merkle([pad(body[0:8]), pad(body[8:16]), body[16:48],
                   sha(pad(body[48:56]), body[56:88]), sha(pad(body[88:96]), body[96:128])], 8)


def domain(kind, version, root):
    return kind + sha(pad(version), root)[:28]


def aggregate_root(kind, index, body, bits, committee_bits, sig, proof, version, root):
    limit = {BEFORE_ELECTRA: 2048, ELECTRA: 131072, GLOAS: None}[kind]
    fields = [bitlist_root(bits, limit), data_root(body), signature_root(sig)]
    if kind != BEFORE_ELECTRA:
        fields.append(pad(committee_bits))
    # Since Gloas the attestation is a progressive container (EIP-7495), with its four fields active.
    aggregate = sha(progressive(fields), pad(b"\x0f")) if kind == GLOAS else merkle(fields, 4)
    message = merkle([pad(le(index)), aggregate, signature_root(proof)], 4)
    return sha(message, domain(b"\6\0\0\0", version, root))


def registration_root(fee, gas, timestamp, pubkey, genesis_version):
    message = merkle([pad(fee), pad(le(gas)), pad(le(timestamp)), sha(pubkey[:32], pad(pubkey[32:]))], 4)
    return sha(message, domain(b"\0\0\0\1", genesis_version, bytes(32)))


def ptc_root(block, slot, present, available, version, root):
    """Gloas: PayloadAttestationData, under DOMAIN_PTC_ATTESTER."""
    message = merkle([block, pad(le(slot)), pad(bytes([present])), pad(bytes([available]))], 4)
    return sha(message, domain(b"\x0c\0\0\0", version, root))


def envelope_root(payload, requests, builder, block, parent, version, root):
    """Gloas: ExecutionPayloadEnvelope, under DOMAIN_BEACON_BUILDER. A progressive container of five
    fields, all active; the payload and the execution requests are given as their roots."""
    message = sha(progressive([payload, requests, pad(le(builder)), block, parent]), pad(b"\x1f"))
    return sha(message, domain(b"\x0b\0\0\0", version, root))


def preferences_root(dependent, slot, index, fee, gas, version, root):
    """Gloas: ProposerPreferences, under DOMAIN_PROPOSER_PREFERENCES."""
    message = merkle([dependent, pad(le(slot)), pad(le(index)), pad(fee), pad(le(gas))], 8)
    return sha(message, domain(b"\x0d\0\0\0", version, root))


# --- the duties ------------------------------------------------------------------------------------

def send_aggregate(emu, key, version, root, kind, index, body, bits, committee_bits, sig, proof):
    start = header(key, version, root) + bytes([kind])
    start += le(index) + body + struct.pack(">I", len(bits)) + (committee_bits if kind else bytes(8))
    sw = emu.send(BEGIN, start)[1]
    for i in range(0, len(bits), 255):
        if sw == 0x9000:
            sw = emu.send(BITS, bits[i:i + 255])[1]
    return emu.send(END, sig + proof) if sw == 0x9000 else (b"", sw)


def version_of(fork, epoch):
    """The examples write the fork in two styles."""
    name = "current" if epoch >= int(fork["epoch"]) else "previous"
    return unhex(fork.get(f"{name}_version") or fork[f"{name}Version"])


def test_api_examples(emu):
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    examples = doc["post"]["requestBody"]["content"]["application/json"]["examples"]
    key = done = 0
    for name, example in examples.items():
        v = example["value"]
        kind = v["type"]
        if "signingRoot" not in v or "fork_info" not in v:
            continue  # Gloas payload duties have no published root; registration and deposit: see below
        if kind in ("BLOCK", "BLOCK_V2") and "block_header" not in v.get("beacon_block", {}):
            print(f"skip {name}: a full block, not a header (before Bellatrix)")
            continue
        key += 1
        fork, root = v["fork_info"]["fork"], unhex(v["fork_info"]["genesis_validators_root"])
        assert emu.enable(root)[0] == 0x9000
        expected, seen = unhex(v["signingRoot"]), None

        def head(epoch):
            return header(key, version_of(fork, int(epoch)), root)

        if kind == "ATTESTATION":
            a = v["attestation"]
            body = attestation(a["slot"], a["index"], unhex(a["beacon_block_root"]),
                               a["source"]["epoch"], unhex(a["source"]["root"]),
                               a["target"]["epoch"], unhex(a["target"]["root"]))
            sig, sw = emu.send(ATTEST, head(a["target"]["epoch"]) + body)
        elif kind == "BLOCK_V2":
            h = v["beacon_block"]["block_header"]
            body = le(h["slot"]) + le(h["proposer_index"])
            body += unhex(h["parent_root"]) + unhex(h["state_root"]) + unhex(h["body_root"])
            sig, sw = emu.send(BLOCK, head(int(h["slot"]) // 32) + body)
        elif kind == "AGGREGATION_SLOT":
            slot = int(v["aggregation_slot"]["slot"])
            sig, sw = emu.send(AGGREGATION_SLOT, head(slot // 32) + le(slot))
        elif kind == "RANDAO_REVEAL":
            epoch = int(v["randao_reveal"]["epoch"])
            sig, sw = emu.send(RANDAO, head(epoch) + le(epoch))
        elif kind == "SYNC_COMMITTEE_MESSAGE":
            m = v["sync_committee_message"]
            sig, sw = emu.send(SYNC_MESSAGE, head(int(m["slot"]) // 32) + unhex(m["beacon_block_root"]))
        elif kind == "SYNC_COMMITTEE_SELECTION_PROOF":
            m = v["sync_aggregator_selection_data"]
            sig, sw = emu.send(SYNC_SELECTION, head(int(m["slot"]) // 32) + le(m["slot"]) + le(m["subcommittee_index"]))
        elif kind == "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF":
            m = v["contribution_and_proof"]
            c = m["contribution"]
            bits = unhex(c["aggregation_bits"])  # the example uses a small test network: fewer bits, same chunk
            start = head(int(c["slot"]) // 32) + CONTRIBUTION + le(m["aggregator_index"]) + le(c["slot"])
            start += unhex(c["beacon_block_root"]) + le(c["subcommittee_index"]) + bits + bytes(16 - len(bits))
            assert emu.send(BEGIN, start)[1] == 0x9000
            sig, sw = emu.send(END, unhex(c["signature"]) + unhex(m["selection_proof"]))
        elif kind in ("AGGREGATE_AND_PROOF", "AGGREGATE_AND_PROOF_V2"):
            m = v["aggregate_and_proof"]
            layout = {"ELECTRA": ELECTRA, "FULU": ELECTRA, "GLOAS": GLOAS}.get(m.get("version"), BEFORE_ELECTRA)
            m = m.get("data", m)
            g, a = m["aggregate"], m["aggregate"]["data"]
            body = attestation(a["slot"], a["index"], unhex(a["beacon_block_root"]),
                               a["source"]["epoch"], unhex(a["source"]["root"]),
                               a["target"]["epoch"], unhex(a["target"]["root"]))
            version = version_of(fork, int(a["slot"]) // 32)
            parts = (layout, int(m["aggregator_index"]), body, unhex(g["aggregation_bits"]),
                     unhex(g.get("committee_bits", "0x")), unhex(g["signature"]), unhex(m["selection_proof"]))
            check(f"the root computed here for {name} is the published one",
                  aggregate_root(*parts, version, root) == expected)
            sig, sw = send_aggregate(emu, key, version, root, *parts)
        elif kind == "VOLUNTARY_EXIT":
            m = v["voluntary_exit"]
            duty = head(m["epoch"]) + le(m["epoch"]) + le(m["validator_index"])
            emu.write(EXIT, duty)
            check("an exit can be rejected on the device", (emu.choose("Reject"), emu.answer()[1])[1] == DENIED)
            emu.write(EXIT, duty)
            seen = emu.choose("Approve")
            sig, sw = emu.answer()
            check("the exit screen shows the validator and the epoch",
                  shown(seen, "Validator") == m["validator_index"] and shown(seen, "Epoch") == m["epoch"], str(seen))
        else:
            check(f"API example {name} has a test", False, kind)
            continue
        pk = emu.pubkey(key)
        good = sw == 0x9000 and bls.Verify(pk, expected, sig)
        bad = sw == 0x9000 and bls.Verify(pk, bytes([expected[0] ^ 1]) + expected[1:], sig)
        check(f"API example {name}", good and not bad, hex(sw))
        done += 1
    check("API examples found", done >= 22, f"{done} examples")


def test_aggregates(emu):
    """Bit lists of every awkward size, in several commands, against the root computed here."""
    root, version = secrets.token_bytes(32), b"\0\0\0\7"
    assert emu.enable(root)[0] == 0x9000
    key, pk = 30, emu.pubkey(30)
    body = attestation(1000, 3, b"\5" * 32, 30, b"\6" * 32, 31, b"\7" * 32)
    sig, proof = secrets.token_bytes(96), secrets.token_bytes(96)
    # For Gloas, the sizes sit around the ends of the subtrees: 1, 5, 21, 85 and 341 chunks of 256 bits.
    for kind, name, sizes in (
            (BEFORE_ELECTRA, "before Electra", (0, 1, 7, 8, 9, 255, 256, 257, 511, 2040, 2047, 2048)),
            (ELECTRA, "since Electra", (0, 1, 256, 2048, 2049, 65535, 65536, 65537, 131071, 131072)),
            (GLOAS, "since Gloas", (0, 1, 255, 256, 257, 1279, 1280, 1281, 5376, 5377, 21760, 21761, 87296, 87297,
                                    131071, 131072))):
        wrong = []
        for bits in sizes:
            value = secrets.randbits(bits) | (1 << bits)  # the bit that ends the list
            serialized = value.to_bytes(bits // 8 + 1, "little")
            committee = secrets.token_bytes(8)
            parts = (kind, 77, body, serialized, committee, sig, proof)
            out, sw = send_aggregate(emu, key, version, root, *parts)
            if sw != 0x9000 or not bls.Verify(pk, aggregate_root(*parts, version, root), out):
                wrong.append(bits)
        check(f"aggregates {name}, {len(sizes)} sizes of bit list", not wrong, f"wrong for {wrong} bits" if wrong else "")

    def start(electra, length):
        data = header(key, version, root) + bytes([ELECTRA if electra else BEFORE_ELECTRA])
        return emu.send(BEGIN, data + le(77) + body + struct.pack(">I", length) + bytes(8))[1]

    check("bits without a start are refused", emu.send(BITS, b"\1")[1] == BAD_DUTY)
    check("an end without a start is refused", emu.send(END, sig + proof)[1] == BAD_DUTY)
    check("an empty bit list is refused", start(False, 0) == BAD_DUTY)
    check("a bit list longer than the limit is refused", start(False, 258) == BAD_DUTY and start(True, 16386) == BAD_DUTY)
    assert start(False, 4) == 0x9000
    check("an end before all the bits is refused",
          emu.send(BITS, b"\xff\xff")[1] == 0x9000 and emu.send(END, sig + proof)[1] == BAD_DUTY)
    assert start(False, 2) == 0x9000
    check("more bits than announced are refused", emu.send(BITS, b"\1\1\1")[1] == BAD_DUTY)
    assert start(False, 2) == 0x9000
    check("a list without its end bit is refused", emu.send(BITS, b"\xff\0")[1] == BAD_DUTY)
    assert start(False, 257) == 0x9000
    check("one bit over the limit is refused",
          emu.send(BITS, bytes(255))[1] == 0x9000 and emu.send(BITS, b"\0\2")[1] == BAD_DUTY)
    assert start(False, 2) == 0x9000 and emu.send(BITS, b"\xff\1")[1] == 0x9000
    other = secrets.token_bytes(32)
    assert emu.enable(other)[0] == 0x9000
    check("an aggregate started for another network is not finished", emu.send(END, sig + proof)[1] == NOT_ENABLED)


def test_registration(emu):
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    v = doc["post"]["requestBody"]["content"]["application/json"]["examples"]["VALIDATOR_REGISTRATION"]["value"]
    r = v["validator_registration"]
    fee, gas, stamp = unhex(r["fee_recipient"]), int(r["gas_limit"]), int(r["timestamp"])
    genesis = [x for x in (bytes(4), b"\0\0\0\1")
               if registration_root(fee, gas, stamp, unhex(r["pubkey"]), x) == unhex(v["signingRoot"])]
    check("the registration root computed here is the published one", len(genesis) == 1)
    genesis = genesis[0] if genesis else bytes(4)

    root = secrets.token_bytes(32)
    assert emu.send(RESET)[1] == 0x9000 and emu.enable(root)[0] == 0x9000
    key, pk = 3, emu.pubkey(3)
    duty = header(key, genesis, root) + fee + le(gas) + le(stamp)
    emu.write(SET_FEE, fee + le(gas))
    check("the fee recipient can be rejected", (emu.choose("Reject"), emu.answer()[1])[1] == DENIED)
    emu.write(SET_FEE, fee + le(gas))
    seen = emu.choose("Approve")
    check("the screen shows the fee recipient and the gas limit",
          emu.answer()[1] == 0x9000 and shown(seen, "Recipient").lower() == "0x" + fee.hex()
          and shown(seen, "Gas limit") == str(gas), str(seen))
    sig, sw = emu.send(REGISTRATION, duty)
    expected = registration_root(fee, gas, stamp, pk, genesis)
    check("a registration for the approved recipient is signed, with the device's own key in it",
          sw == 0x9000 and bls.Verify(pk, expected, sig))
    thief = header(key, genesis, root) + secrets.token_bytes(20) + le(gas) + le(stamp)
    check("another fee recipient is refused", emu.send(REGISTRATION, thief)[1] == SETTING)
    check("another gas limit is refused",
          emu.send(REGISTRATION, header(key, genesis, root) + fee + le(gas + 1) + le(stamp))[1] == SETTING)
    check("another network is refused",
          emu.send(REGISTRATION, header(key, genesis, secrets.token_bytes(32)) + fee + le(gas) + le(stamp))[1] == NOT_ENABLED)


def deposit_root(pk, credentials, amount, version):
    """The signing root of a DepositMessage, under the genesis fork version and a zero root."""
    message = merkle([sha(pk[:32], pad(pk[32:])), credentials, pad(le(amount))], 4)
    return sha(message, domain(b"\3\0\0\0", version, bytes(32)))


def test_deposit(emu):
    """A deposit is asked on the screen every time, which shows the amount, the withdrawal
    credentials in full and the network. Credentials that allow no withdrawal are refused, and so is
    a genesis fork version that is not the one of a network the device knows by name."""
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    v = doc["post"]["requestBody"]["content"]["application/json"]["examples"]["DEPOSIT"]["value"]
    d = v["deposit"]
    example = (unhex(d["pubkey"]), unhex(d["withdrawal_credentials"]), int(d["amount"]),
               unhex(d["genesis_fork_version"]))
    check("the deposit root computed here is the published one", deposit_root(*example) == unhex(v["signingRoot"]))
    assert emu.send(RESET)[1] == 0x9000 and emu.enable(HOODI)[0] == 0x9000
    key, pk, hoodi = 2, emu.pubkey(2), bytes.fromhex("10000910")
    sig, sw = emu.send(TEST_DEPOSIT, header(key, example[3], HOODI) + example[0] + example[1] + le(example[2]))
    check("test build: the API's example of a deposit, another key's, is signed for its published root",
          sw == 0x9000 and bls.Verify(pk, unhex(v["signingRoot"]), sig))

    address = secrets.token_bytes(20)
    credentials = b"\1" + bytes(11) + address
    deposit = header(key, hoodi, HOODI) + credentials + le(32 * 10**9)
    check("a deposit can be rejected", ask(emu, DEPOSIT, deposit, "Reject")[1] == DENIED)
    sig, sw, seen = ask(emu, DEPOSIT, deposit)
    check("a deposit is signed once approved, with the device's own key in it",
          sw == 0x9000 and bls.Verify(pk, deposit_root(pk, credentials, 32 * 10**9, hoodi), sig), f"{sw:04X}")
    check("the screen shows the amount, the withdrawal credentials in full and the network",
          shown(seen, "Amount") == "32 ETH" and shown(seen, "Withdrawal").lower() == "0x" + credentials.hex()
          and shown(seen, "Network") == "Hoodi", str(seen))
    compounding = b"\2" + bytes(11) + address
    sig, sw, seen = ask(emu, DEPOSIT, header(key, hoodi, HOODI) + compounding + le(1_500_000_000))
    check("compounding credentials, and 1.5 ETH shown as such",
          sw == 0x9000 and shown(seen, "Amount") == "1.5 ETH"
          and bls.Verify(pk, deposit_root(pk, compounding, 1_500_000_000, hoodi), sig), str(seen))
    bls_key = b"\0" + secrets.token_bytes(31)
    sig, sw, seen = ask(emu, DEPOSIT, header(key, hoodi, HOODI) + bls_key + le(10**9 + 1))
    check("BLS credentials, and an amount to the Gwei",
          sw == 0x9000 and shown(seen, "Amount") == "1.000000001 ETH"
          and bls.Verify(pk, deposit_root(pk, bls_key, 10**9 + 1, hoodi), sig), str(seen))
    for name, data in (
            ("credentials of no known kind", header(key, hoodi, HOODI) + b"\3" + bytes(11) + address),
            ("an address not preceded by 11 zero bytes", header(key, hoodi, HOODI) + b"\1" + bytes(10) + b"\1" + address),
            ("another network's genesis fork version", header(key, bytes(4), HOODI) + credentials)):
        sw = emu.send(DEPOSIT, data + le(32 * 10**9))[1]
        check(f"a deposit with {name} is refused before the screen", sw == BAD_DUTY and "is ready" in emu.screen(),
              f"{sw:04X}")
    other, version = secrets.token_bytes(32), secrets.token_bytes(4)
    assert emu.enable(other)[0] == 0x9000
    sig, sw, seen = ask(emu, DEPOSIT, header(key, version, other) + credentials + le(32 * 10**9))
    check("on a network the device does not know by name, the screen shows the genesis fork version",
          sw == 0x9000 and shown(seen, "Network").lower() == "genesis fork 0x" + version.hex()
          and bls.Verify(pk, deposit_root(pk, credentials, 32 * 10**9, version), sig), str(seen))


def test_unanswered(emu):
    """A question left on the screen for a minute is answered no, with a status of its own, and the
    device signs again: an exit that nobody approves does not hold the other duties for longer."""
    root, capella = secrets.token_bytes(32), bytes.fromhex("03000000")
    assert emu.send(RESET)[1] == 0x9000 and emu.enable(root)[0] == 0x9000
    emu.sock.settimeout(120)
    start = time.monotonic()
    emu.write(EXIT, header(0, capella, root) + le(5) + le(7))
    time.sleep(1)
    shown_first = emu.screen()
    sw = emu.answer()[1]
    waited = time.monotonic() - start
    emu.sock.settimeout(60)
    shown_after = emu.wait_screen("is ready")
    check("an exit left a minute on the screen is answered no, as unanswered",
          "Exit" in shown_first and sw == UNANSWERED and 59 <= waited <= 70 and "is ready" in shown_after,
          f"{sw:04X} after {waited:.1f} s, first {shown_first!r}, then {shown_after!r}")
    check("and the device signs again", emu.send(RANDAO, header(0, capella, root) + le(5))[1] == 0x9000)


def test_gloas(emu):
    """The duties Gloas added: a vote of the payload timeliness committee, the envelope of a payload
    the validator built itself, and a proposer's preferences, for the approved fee recipient only."""
    root, version = secrets.token_bytes(32), secrets.token_bytes(4)
    assert emu.send(RESET)[1] == 0x9000 and emu.enable(root)[0] == 0x9000
    key, pk = 5, emu.pubkey(5)
    block, slot = secrets.token_bytes(32), 123456
    for present, available in ((0, 0), (0, 1), (1, 0), (1, 1)):
        duty = header(key, version, root) + block + le(slot) + bytes([present, available])
        for turn in ("", " again"):
            sig, sw = emu.send(PAYLOAD_ATTESTATION, duty)
            check(f"a payload timeliness vote, payload_present {present} and blob_data_available {available}, "
                  f"is signed{turn}: nothing in it can be slashed",
                  sw == 0x9000 and bls.Verify(pk, ptc_root(block, slot, present, available, version, root), sig), hex(sw))
    for flags in (b"\2\0", b"\0\2", b"\xff\1"):
        check(f"a payload timeliness vote whose booleans are {flags.hex()} is refused",
              emu.send(PAYLOAD_ATTESTATION, header(key, version, root) + block + le(slot) + flags)[1] == BAD_DUTY)
    check("a payload timeliness vote one byte short is refused",
          emu.send(PAYLOAD_ATTESTATION, header(key, version, root) + block + le(slot) + b"\1")[1] == BAD_LENGTH)

    payload, requests, parent = (secrets.token_bytes(32) for _ in range(3))
    fields = payload + requests + le(SELF_BUILD) + block + parent
    sig, sw = emu.send(ENVELOPE, header(key, version, root) + fields)
    expected = envelope_root(payload, requests, SELF_BUILD, block, parent, version, root)
    check("the envelope of a payload the validator built itself is signed", sw == 0x9000 and bls.Verify(pk, expected, sig), hex(sw))
    message = sha(progressive([payload, requests, pad(le(SELF_BUILD)), block, parent]), pad(b"\x1f"))
    check("the same envelope under a block's domain does not verify",
          not bls.Verify(pk, sha(message, domain(b"\0\0\0\0", version, root)), sig))
    for builder in (0, 1, 2**63, SELF_BUILD - 1):
        other = payload + requests + le(builder) + block + parent
        check(f"the envelope of builder {builder} is refused",
              emu.send(ENVELOPE, header(key, version, root) + other)[1] == BAD_DUTY)
    check("an envelope for a network that is not enabled is refused",
          emu.send(ENVELOPE, header(key, version, secrets.token_bytes(32)) + fields)[1] == NOT_ENABLED)

    fee, gas, dependent, proposal, index = secrets.token_bytes(20), 60_000_000, secrets.token_bytes(32), 777, 4242
    asked = header(key, version, root) + dependent + le(proposal) + le(index)
    emu.write(SET_FEE, fee + le(gas))
    emu.choose("Approve")
    assert emu.answer()[1] == 0x9000
    sig, sw = emu.send(PREFERENCES, asked + fee + le(gas))
    expected = preferences_root(dependent, proposal, index, fee, gas, version, root)
    check("a proposer's preferences for the approved fee recipient and gas limit are signed",
          sw == 0x9000 and bls.Verify(pk, expected, sig), hex(sw))
    check("preferences with another fee recipient are refused", emu.send(PREFERENCES, asked + secrets.token_bytes(20) + le(gas))[1] == SETTING)
    check("preferences with another gas limit are refused", emu.send(PREFERENCES, asked + fee + le(gas + 1))[1] == SETTING)
    check("preferences for a network that is not enabled are refused",
          emu.send(PREFERENCES, header(key, version, secrets.token_bytes(32)) + asked[40:] + fee + le(gas))[1] == NOT_ENABLED)


def test_before_approval():
    """A device that was never set up signs nothing."""
    emu = Emulator()
    root = secrets.token_bytes(32)
    head = header(0, b"\0\0\0\1", root)
    for name, ins, body in (("aggregation slot", AGGREGATION_SLOT, le(1)), ("RANDAO", RANDAO, le(1)),
                            ("sync message", SYNC_MESSAGE, bytes(32)), ("sync selection", SYNC_SELECTION, bytes(16)),
                            ("exit", EXIT, bytes(16)), ("aggregate", BEGIN, bytes([GLOAS]) + bytes(148)),
                            ("contribution", BEGIN, CONTRIBUTION + bytes(72))):
        check(f"{name}: refused before a network is enabled", emu.send(ins, head + body)[1] == NOT_ENABLED)
    assert emu.enable(root)[0] == 0x9000
    check("registration: refused before a fee recipient is approved",
          emu.send(REGISTRATION, head + bytes(36))[1] == SETTING)
    emu.stop()


def test_eip3076(emu):
    cases = signed = refused = 0
    for path in sorted(glob.glob(f"{DATA}/slashing-protection-interchange-tests/tests/**/*.json", recursive=True)):
        case = json.load(open(path))
        root = unhex(case["genesis_validators_root"])
        assert emu.send(RESET)[1] == 0x9000
        assert emu.enable(root)[0] == 0x9000
        keys, errors = {}, []

        def key_of(pubkey):
            return keys.setdefault(pubkey.lower(), len(keys))

        for n, step in enumerate(case["steps"]):
            interchange = step["interchange"]
            file_root = unhex(interchange["metadata"]["genesis_validators_root"])
            # An import starts with the network check, even when it holds no validator.
            imported = emu.send(IMPORT, bytes(30) + file_root)[1] == 0x9000
            for entry in interchange["data"] or []:
                blocks = [int(x["slot"]) for x in entry["signed_blocks"]]
                votes = entry["signed_attestations"]
                data = struct.pack(">I", key_of(entry["pubkey"])) + bytes([bool(blocks), bool(votes)])
                data += le(max(blocks, default=0))
                data += le(max((int(x["source_epoch"]) for x in votes), default=0))
                data += le(max((int(x["target_epoch"]) for x in votes), default=0)) + file_root
                imported &= emu.send(IMPORT, data)[1] == 0x9000
            if imported != step["should_succeed"] and not step["contains_slashable_data"]:
                errors.append(f"step {n}: import {imported}, expected {step['should_succeed']}")
            if not imported:
                break
            for kind, ins in (("blocks", BLOCK), ("attestations", ATTEST)):
                for x in step[kind]:
                    key = key_of(x["pubkey"])
                    if kind == "blocks":
                        duty = header(key, b"\0\0\0\1", root) + le(x["slot"]) + le(0) + secrets.token_bytes(96)
                    else:
                        duty = vote(key, root, x["source_epoch"], x["target_epoch"])
                    ok = {0x9000: True, SLASHABLE: False}[emu.send(ins, duty)[1]]
                    signed, refused = signed + ok, refused + (not ok)
                    if ok != x["should_succeed"]:
                        errors.append(f"step {n} {kind} {x}: {ok}")
        cases += 1
        check(f"EIP-3076 {case['name']}", not errors, "; ".join(errors))
    check("EIP-3076 cases found", cases >= 38, f"{cases} cases, {signed} signed, {refused} refused")


def test_threshold(emu):
    assert emu.send(RESET)[1] == 0x9000
    root = secrets.token_bytes(32)
    assert emu.enable(root)[0] == 0x9000
    secret, slope = (secrets.randbelow(curve_order - 1) + 1 for _ in range(2))
    shares = {i: (secret + slope * i) % curve_order for i in (1, 2, 3)}
    group = G1_to_pubkey(multiply(G1, secret))
    body = attestation(64, 0, b"\2" * 32, 1, b"\3" * 32, 2, b"\4" * 32)

    # The signing root, computed here apart from the device.
    def sha(x, y):
        return hashlib.sha256(x + y).digest()

    def pad(x):
        return x + bytes(32 - len(x))

    zero = bytes(32)
    left = sha(sha(pad(le(64)), pad(le(0))), sha(b"\2" * 32, sha(pad(le(1)), b"\3" * 32)))
    right = sha(sha(sha(pad(le(2)), b"\4" * 32), zero), sha(zero, zero))
    domain = b"\1\0\0\0" + sha(pad(b"\0\0\0\1"), root)[:28]
    message = sha(sha(left, right), domain)

    partial = {}
    for i, share in shares.items():
        sig, sw = emu.send(SHARE, share.to_bytes(32, "big") + header(i, b"\0\0\0\1", root) + body)
        assert sw == 0x9000, hex(sw)
        partial[i] = sig
    for pair in ((1, 2), (1, 3), (2, 3)):
        total = None
        for i in pair:
            j = pair[0] if i == pair[1] else pair[1]
            coefficient = j * pow(j - i, -1, curve_order) % curve_order
            part = multiply(signature_to_G2(partial[i]), coefficient)
            total = part if total is None else add(total, part)
        check(f"threshold 2 of 3, devices {pair}", bls.Verify(group, message, G2_to_signature(total)))
    check("one partial signature is not enough", not bls.Verify(group, message, partial[1]))


def combine(partial, pair):
    """The group's signature from two partial ones (Lagrange at zero)."""
    total = None
    for i in pair:
        j = pair[0] if i == pair[1] else pair[1]
        part = multiply(signature_to_G2(partial[i]), j * pow(j - i, -1, curve_order) % curve_order)
        total = part if total is None else add(total, part)
    return G2_to_signature(total)


def test_keys(emu):
    """Keys used in turn: each signature is made with the key asked for."""
    assert emu.send(RESET)[1] == 0x9000
    root = secrets.token_bytes(32)
    assert emu.enable(root)[0] == 0x9000
    wrong = []
    for n, key in enumerate((0, 1, 31, 0, 31, 1, 17, 0)):
        body = attestation(n, 0, secrets.token_bytes(32), n, bytes(32), n + 1, bytes(32))
        sig, sw = emu.send(ATTEST, header(key, b"\0\0\0\1", root) + body)
        message = sha(data_root(body), domain(b"\1\0\0\0", b"\0\0\0\1", root))
        if sw != 0x9000 or not bls.Verify(emu.pubkey(key), message, sig):
            wrong.append(key)
    check("keys used in turn each sign with their own key", not wrong, str(wrong))
    check("the keys are all different", len({emu.pubkey(k) for k in (0, 1, 17, 31)}) == 4)


LABEL = b"ledger-validator-signer share import v1"


def plain(text):
    """A text of the screen without its spaces: a line may end where a space was."""
    return text.replace(" ", "")


def seal_share(device_pub, slot, index, group, share, source=0, target=0, block=0, flags=0):
    """What is sent to a device to import one share: the header in clear, then the share sealed to
    the device's key (ECDH on P-256, HKDF-SHA256, AES-256-GCM over the share, header authenticated)."""
    head = bytes([slot, index]) + group + le(source) + le(target) + le(block) + bytes([flags])
    sender = ec.generate_private_key(ec.SECP256R1())
    sender_pub = sender.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)
    shared = sender.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), device_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=LABEL + sender_pub + device_pub).derive(shared)
    nonce = secrets.token_bytes(12)
    raw = share if isinstance(share, bytes) else share.to_bytes(32, "big")
    return head + sender_pub + nonce + AESGCM(key).encrypt(nonce, raw, head)


def test_import():
    """An existing key, split in three shares, each imported encrypted into a device of its own."""
    emu = Emulator()
    root = secrets.token_bytes(32)
    assert emu.enable(root)[0] == 0x9000
    check("import: refused before the device has shown its import key",
          emu.send(IMPORT_SHARE, bytes(200))[1] == BAD_IMPORT)

    emu.write(GET_IMPORT_KEY)
    seen = emu.choose("Approve")
    device_pub, sw = emu.answer()
    text = shown(seen, "Key check")
    check("import key: the screen shows its check",
          sw == 0x9000 and len(device_pub) == 65 and text.lower() == hashlib.sha256(device_pub).hexdigest()[:16], text)
    emu.write(GET_IMPORT_KEY)
    emu.choose("Reject")
    check("import key: the user can refuse to give it", emu.answer()[1] == DENIED)
    emu.write(GET_IMPORT_KEY)
    emu.choose("Approve")
    check("import key: the same key every time", emu.answer()[0] == device_pub)

    secret, slope = (secrets.randbelow(curve_order - 1) + 1 for _ in range(2))
    shares = {i: (secret + slope * i) % curve_order for i in (1, 2, 3)}
    group = G1_to_pubkey(multiply(G1, secret))
    before = dict(source=5, target=6, block=100, flags=3)
    good = seal_share(device_pub, 0, 1, group, shares[1], **before)

    def flipped(blob, at):
        return blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1:]

    other_key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    refused = {
        "another slot than the one sealed": flipped(good, 0),
        "another share number": flipped(good, 1),
        "another group key": flipped(good, 20),
        "an earlier starting point": flipped(good, 58),
        "other flags": good[:74] + b"\1" + good[75:],
        "a changed sender key": good[:75] + other_key + good[140:],
        "a changed nonce": flipped(good, 141),
        "a changed share": flipped(good, 160),
        "a changed tag": flipped(good, 199),
        "a share sealed to another device": seal_share(other_key, 0, 1, group, shares[1], **before),
        "a share of zero": seal_share(device_pub, 0, 1, group, bytes(32), **before),
        "a share above the order of the group": seal_share(device_pub, 0, 1, group, curve_order, **before),
        "a slot that does not exist": seal_share(device_pub, 4, 1, group, shares[1], **before),
        "a share number of zero": seal_share(device_pub, 0, 0, group, shares[1], **before),
        "a starting point too large to show": seal_share(device_pub, 0, 1, group, shares[1], source=10 ** 12, flags=1),
    }
    for name, blob in refused.items():
        check(f"import refused: {name}", emu.send(IMPORT_SHARE, blob)[1] == BAD_IMPORT)
    check("import refused: a short message", emu.send(IMPORT_SHARE, good[:-1])[1] == BAD_LENGTH)
    # A starting point sent without its flags would be stored and never read.
    for name, start in (("votes", dict(source=5, target=6, flags=2)), ("blocks", dict(block=100, flags=1)),
                        ("votes and blocks", dict(source=5, target=6, block=100))):
        check(f"import refused: a starting point for {name} without its flag",
              emu.send(IMPORT_SHARE, seal_share(device_pub, 0, 1, group, shares[1], **start))[1] == BAD_IMPORT)
    check("import: nothing was stored by the refused ones", emu.send(ATTEST, vote(SLOT, root, 10, 11))[1] == BAD_KEY)

    emu.write(IMPORT_SHARE, good)
    emu.choose("Reject")
    check("import: the user can reject", emu.answer()[1] == DENIED)
    check("import: nothing is stored after a reject", emu.send(ATTEST, vote(SLOT, root, 10, 11))[1] == BAD_KEY)

    # One share of the key per device: B and C take the two others, each into a slot of its own
    # number, so that the slots differ too.
    holders = {1: (emu, device_pub)}
    for index in (2, 3):
        other = Emulator(number=index - 1)
        assert other.enable(root)[0] == 0x9000
        other.write(GET_IMPORT_KEY)
        other.choose("Approve")
        holders[index] = (other, other.answer()[0])
    devices = {index: holder[0] for index, holder in holders.items()}
    for slot, index in ((0, 1), (1, 2), (2, 3)):
        holder, pub = holders[index]
        holder.write(IMPORT_SHARE, seal_share(pub, slot, index, group, shares[index], **before))
        seen = holder.choose("Approve")
        sw = holder.answer()[1]
        key_text = shown(seen, "Group key").lower()
        ok = (sw == 0x9000 and plain(shown(seen, "Slot")) == f"{slot},share{index}"
              and key_text == f"0x{group[:6].hex()}..{group[-6:].hex()}"
              and plain(shown(seen, "Not before")) == "source5,target6,slot100")
        check(f"import: share {index} into slot {slot}, shown on the screen", ok, str(seen[1:-1]))
        check(f"import: slot {slot} gives the group key and its share number",
              holder.send(PUBKEY, struct.pack(">I", SLOT + slot))[0] == group + bytes([index]))
    check("import: the same share into another slot is refused",
          emu.send(IMPORT_SHARE, seal_share(device_pub, 3, 1, group, shares[1]))[1] == BAD_IMPORT)
    check("import: another share of the same key, in another slot, is refused: the device would sign alone",
          emu.send(IMPORT_SHARE, seal_share(device_pub, 3, 2, group, shares[2], **before))[1] == BAD_IMPORT)

    check("import: a vote at the starting point is refused", emu.send(ATTEST, vote(SLOT, root, 5, 6))[1] == SLASHABLE)
    check("import: a vote from before the starting point is refused",
          emu.send(ATTEST, vote(SLOT, root, 4, 7))[1] == SLASHABLE)
    old_block = header(SLOT, b"\0\0\0\1", root) + le(100) + le(0) + secrets.token_bytes(96)
    check("import: a block at the starting point is refused", emu.send(BLOCK, old_block)[1] == SLASHABLE)

    body = attestation(64, 0, b"\2" * 32, 5, b"\3" * 32, 7, b"\4" * 32)
    message = sha(data_root(body), domain(b"\1\0\0\0", b"\0\0\0\1", root))
    partial = {}
    for slot, index in ((0, 1), (1, 2), (2, 3)):
        partial[index], sw = devices[index].send(ATTEST, header(SLOT + slot, b"\0\0\0\1", root) + body)
        assert sw == 0x9000, hex(sw)
    for pair in ((1, 2), (1, 3), (2, 3)):
        check(f"import: devices of shares {pair} sign a vote for the group key",
              bls.Verify(group, message, combine(partial, pair)))
    check("import: one device alone does not", not bls.Verify(group, message, partial[1]))
    check("import: each device has its own record",
          emu.send(ATTEST, header(SLOT, b"\0\0\0\1", root) + body)[1] == SLASHABLE)

    # Another duty, to see that a slot signs everything a key signs: the block header.
    fields = [le(101), le(7), b"\5" * 32, b"\6" * 32, b"\7" * 32]
    block_root = sha(merkle([pad(f) for f in fields], 8), domain(b"\0\0\0\0", b"\0\0\0\1", root))
    for slot, index in ((0, 1), (2, 3)):
        partial[index], sw = devices[index].send(BLOCK, header(SLOT + slot, b"\0\0\0\1", root) + b"".join(fields))
        assert sw == 0x9000, hex(sw)
    check("import: two devices sign a block for the group key", bls.Verify(group, block_root, combine(partial, (1, 3))))
    epoch = le(9)
    randao = sha(pad(epoch), domain(b"\2\0\0\0", b"\0\0\0\1", root))
    for slot, index in ((1, 2), (2, 3)):
        partial[index], sw = devices[index].send(RANDAO, header(SLOT + slot, b"\0\0\0\1", root) + epoch)
        assert sw == 0x9000, hex(sw)
    check("import: two devices sign a RANDAO reveal for the group key",
          bls.Verify(group, randao, combine(partial, (2, 3))))

    # The same share again, with an earlier starting point: the record does not go back.
    emu.write(IMPORT_SHARE, seal_share(device_pub, 0, 1, group, shares[1], source=0, target=1, block=1, flags=3))
    seen = emu.choose("Approve")
    check("import again: accepted, and the screen keeps the later point",
          emu.answer()[1] == 0x9000 and plain(shown(seen, "Not before")) == "source5,target7,slot101", str(seen[1:-1]))
    check("import again: the record did not go back", emu.send(ATTEST, vote(SLOT, root, 5, 7))[1] == SLASHABLE)

    # Replacing a device: the key is split again and every holder takes its new share, in the slot
    # of its old one. A share of the old split is then of no use, and a holder keeps its record.
    new_slope = secrets.randbelow(curve_order - 1) + 1
    new_shares = {i: (secret + new_slope * i) % curve_order for i in (1, 2, 3)}
    check("new split: a new share is refused in another slot than the old one",
          emu.send(IMPORT_SHARE, seal_share(device_pub, 3, 1, group, new_shares[1]))[1] == BAD_IMPORT)
    for slot, index in ((0, 1), (1, 2), (2, 3)):
        holder, pub = holders[index]
        holder.write(IMPORT_SHARE, seal_share(pub, slot, index, group, new_shares[index]))
        holder.choose("Approve")
        assert holder.answer()[1] == 0x9000
    check("new split: the record did not go back", emu.send(ATTEST, vote(SLOT, root, 5, 7))[1] == SLASHABLE)
    body = attestation(96, 0, b"\2" * 32, 7, b"\3" * 32, 9, b"\4" * 32)
    message = sha(data_root(body), domain(b"\1\0\0\0", b"\0\0\0\1", root))
    fresh = {}
    for slot, index in ((0, 1), (1, 2), (2, 3)):
        fresh[index], sw = devices[index].send(ATTEST, header(SLOT + slot, b"\0\0\0\1", root) + body)
        assert sw == 0x9000, hex(sw)
    check("new split: the new shares sign for the same key",
          all(bls.Verify(group, message, combine(fresh, pair)) for pair in ((1, 2), (1, 3), (2, 3))))
    left_out = {1: fresh[1], 3: bls.Sign(shares[3], message)}
    check("new split: a share of the old split does not combine with a new one",
          not bls.Verify(group, message, combine(left_out, (1, 3))))

    for device in devices.values():
        device.stop()
    emu = Emulator(fresh=False, number=1)
    check("import: the share is kept after a restart",
          emu.send(PUBKEY, struct.pack(">I", SLOT + 1))[0] == group + bytes([2]))
    check("import: its record too", emu.send(ATTEST, vote(SLOT + 1, root, 7, 9))[1] == SLASHABLE)
    check("import: and it signs the next vote", emu.send(ATTEST, vote(SLOT + 1, root, 9, 10))[1] == 0x9000)
    emu.stop()


def test_replacement():
    """Device C of a 2-of-3 set is replaced by a new device D: four devices, one share each.
    A and B take their new shares first, D comes last and starts from what their screens showed."""
    root = secrets.token_bytes(32)
    secret = secrets.randbelow(curve_order - 1) + 1
    group = G1_to_pubkey(multiply(G1, secret))
    x, y = b"\x11" * 32, b"\x22" * 32  # two heads: the same target with each is a double vote

    def split():
        slope = secrets.randbelow(curve_order - 1) + 1
        return {i: (secret + slope * i) % curve_order for i in (1, 2, 3)}

    def start():
        made = {}
        for number, name in enumerate("ABCD"):
            emu = Emulator(number=number)
            assert emu.enable(root)[0] == 0x9000
            emu.write(GET_IMPORT_KEY)
            emu.choose("Approve")
            made[name] = (emu, emu.answer()[0])
        shares = split()
        for name, index in (("A", 1), ("B", 2), ("C", 3)):
            load(made[name], index, shares[index], source=5, target=6, block=100, flags=3)
        return made

    def load(holder, index, share, **point):
        """Imports a share with a press, and gives the starting point as the screen shows it."""
        emu, device_pub = holder
        emu.write(IMPORT_SHARE, seal_share(device_pub, 0, index, group, share, **point))
        seen = emu.choose("Approve")
        assert emu.answer()[1] == 0x9000
        return [int(n) for n in re.fullmatch(r"source(\d+),target(\d+),slot(\d+)",
                                             plain(shown(seen, "Not before"))).groups()]

    def ask(holder, source, target, head):
        body = attestation(32 * target, 0, head, source, b"\3" * 32, target, b"\4" * 32)
        sig, sw = holder[0].send(ATTEST, header(SLOT, b"\0\0\0\1", root) + body)
        return sig, sw, sha(data_root(body), domain(b"\1\0\0\0", b"\0\0\0\1", root))

    def signed(d, names, numbers, source, target, head):
        """Both devices sign, and their two partial signatures give the key's signature."""
        partial, answers, message = {}, [], None
        for name, number in zip(names, numbers):
            partial[number], sw, message = ask(d[name], source, target, head)
            answers.append(sw)
        return answers == [0x9000, 0x9000] and bls.Verify(group, message, combine(partial, numbers))

    def unusable(d, names, numbers, source, target, head):
        """Both devices sign, and what they give is not the key's signature."""
        partial, answers, message = {}, [], None
        for name, number in zip(names, numbers):
            partial[number], sw, message = ask(d[name], source, target, head)
            answers.append(sw)
        return answers == [0x9000, 0x9000] and not bls.Verify(group, message, combine(partial, numbers))

    def stop(d):
        for emu, _ in d.values():
            emu.stop()

    # Why the order matters. D is given its share, starting at "the present epoch", while B still
    # holds its old share. The old split still combines with C, and the result is a double vote.
    # (Reported by Zealynx.)
    d, new = start(), split()
    load(d["D"], 3, new[3], source=7, target=8, block=300, flags=3)
    load(d["A"], 1, new[1])
    first = signed(d, "BC", (2, 3), 8, 10, x)
    load(d["B"], 2, new[2])
    second = signed(d, "AD", (1, 3), 8, 10, y)
    check("replacement, wrong order: with D loaded before B has its new share, a double vote exists",
          first and second)
    stop(d)

    # The right order. Before it, a host has A and C sign a vote far ahead while B is away.
    d, new = start(), split()
    check("replacement: before it, A and C sign a vote for target 1000 that B never sees",
          signed(d, "AC", (1, 3), 8, 1000, x))
    on_a = load(d["A"], 1, new[1])
    check("replacement: between the two presses the old split still signs, here B and C",
          signed(d, "BC", (2, 3), 1000, 1001, x))
    on_b = load(d["B"], 2, new[2])
    check("replacement: A's and B's screens show the records they keep",
          on_a == [8, 1000, 100] and on_b == [1000, 1001, 100], f"{on_a} {on_b}")
    check("replacement: once A and B have their new shares, C's share combines with neither",
          unusable(d, "AC", (1, 3), 1000, 1002, y) and unusable(d, "BC", (2, 3), 1000, 1003, y))
    point = [max(pair) for pair in zip(on_a, on_b)]
    on_d = load(d["D"], 3, new[3], source=point[0], target=point[1], block=point[2], flags=3)
    check("replacement: D's screen shows the higher of the two", on_d == [1000, 1001, 100], str(on_d))
    refused = [ask(d["D"], source, target, y)[1] == SLASHABLE
               for source, target in ((8, 10), (8, 1000), (1000, 1001), (999, 1004))]
    check("replacement: D refuses every vote that could conflict with one of the old split",
          all(refused), str(refused))
    late_block = header(SLOT, b"\0\0\0\1", root) + le(100) + le(0) + secrets.token_bytes(96)
    check("replacement: and a block at the slot it starts from", d["D"][0].send(BLOCK, late_block)[1] == SLASHABLE)
    check("replacement: B and D sign the next vote for the key", signed(d, "BD", (2, 3), 1000, 1004, y))
    check("replacement: A and D too", signed(d, "AD", (1, 3), 1000, 1005, y))
    stop(d)


def ask(emu, ins, data, choice="Approve"):
    """A command that waits for a press: the answer, the status, and what the screens showed."""
    emu.write(ins, data)
    for _ in range(100):  # the device derives a key before it shows anything
        if not any(t in emu.screen() for t in HOME):
            break
        time.sleep(0.1)
    seen = emu.choose(choice)
    out, sw = emu.answer()
    return out, sw, seen


def test_record():
    """A key derived on the device, across an update that empties the app's memory. The key is
    started with a press, the export of its record stops it, and that export starts it again."""
    root, key = secrets.token_bytes(32), 7
    number = struct.pack(">I", key)
    head = header(key, b"\0\0\0\1", root)

    def block(slot):
        return head + le(slot) + le(0) + secrets.token_bytes(96)

    def nothing_signed(emu, why):
        """A vote, a block, a duty that can't be slashed and an exit: all refused, for `why`."""
        duties = ((ATTEST, vote(key, root, 900, 901)), (BLOCK, block(900)), (RANDAO, head + le(1)),
                  (EXIT, head + bytes(16)))
        return all(emu.send(ins, data)[1] == why for ins, data in duties)

    def record(seen):
        """What an approval showed: its first screen, then the key, the votes and the blocks."""
        return seen[0], shown(seen, "Key"), plain(shown(seen, "Votes")), plain(shown(seen, "Blocks"))

    def floor(source=0, target=0, slot=0, flags=3, who=key, network=root):
        """What a key is started from: the last vote and the last block it signed, on a network."""
        return struct.pack(">I", who) + bytes([flags]) + le(source) + le(target) + le(slot) + network

    def block_of(who, slot):
        return header(who, b"\0\0\0\1", root) + le(slot) + le(0) + secrets.token_bytes(96)

    started = ("Start key / as new", str(key))
    floored = "Start key / from a floor"
    exported = ("Export record / and stop key", str(key))
    imported = ("Import record / and start key", str(key))

    def flipped(blob, at):
        return blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1:]

    emu = Emulator(started=False)
    check("record: after an install the first screen is the usual one, though no key's states can be read yet",
          "is ready" in emu.wait_screen(HOME, 10))
    check("record: no export before a network is enabled", emu.send(EXPORT, number)[1] == NOT_ENABLED)
    assert emu.enable(root)[0] == 0x9000
    check("record: after an install, a derived key signs no duty", nothing_signed(emu, NOT_STARTED))
    check("record: and it has nothing to export", emu.send(EXPORT, number)[1] == NOT_STARTED)
    sw = ask(emu, START, number, "Reject")[1]
    check("record: starting a key can be rejected, and it still signs nothing",
          sw == DENIED and nothing_signed(emu, NOT_STARTED))
    _, sw, seen = ask(emu, START, number)
    check("record: a press starts the key as new, and the screen says that nothing was signed",
          sw == 0x9000 and record(seen) == started + ("nonesigned", "nonesigned"), str(seen))
    check("record: the key signs from there",
          emu.send(ATTEST, vote(key, root, 10, 11))[1] == 0x9000 and emu.send(BLOCK, block(100))[1] == 0x9000)
    check("record: another key is still not started",
          emu.send(ATTEST, vote(key + 1, root, 10, 11))[1] == NOT_STARTED)
    check("record: a started key is not started again", emu.send(START, number)[1] == BAD_KEY)

    sw = ask(emu, EXPORT, number, "Reject")[1]
    check("record: an export can be rejected, and the key keeps signing",
          sw == DENIED and emu.send(ATTEST, vote(key, root, 11, 12))[1] == 0x9000)
    first, sw, seen = ask(emu, EXPORT, number)
    fields = (first[:4], first[4:52], first[52:84], first[84:85], first[85:93], first[93:101], first[101:109])
    check("record: the export holds the key, the network and the record that the screen shows",
          sw == 0x9000 and len(first) == 141 and record(seen) == exported + ("source11,target12", "slot100")
          and fields == (number, emu.pubkey(key), root, b"\3", le(11), le(12), le(100)), str(seen))
    check("record: once exported, the key signs no duty", nothing_signed(emu, STOPPED))
    check("record: its state can be read", emu.send(MARK, number)[0][32:] == b"\2")
    check("record: a stopped key is not started as new", emu.send(START, number)[1] == STOPPED)
    check("floor: a stopped key takes no floor", emu.send(START, floor(50, 51, 500))[1] == STOPPED)
    again, sw, _ = ask(emu, EXPORT, number)
    check("record: a stopped key gives the same export again", sw == 0x9000 and again == first)
    emu.stop()
    emu = Emulator(fresh=False)
    check("record: the key is still stopped after a restart", nothing_signed(emu, STOPPED))

    places = {"the key number": 3, "the validator's key": 20, "the flags": 84, "the source": 85,
              "the target": 93, "the slot": 101, "the tag": 140}
    for name, at in places.items():
        check(f"record: an export with {name} changed is refused", emu.send(RECORD, flipped(first, at))[1] == BAD_IMPORT)
    check("record: an export for another network is refused", emu.send(RECORD, flipped(first, 60))[1] == NOT_ENABLED)
    check("record: a short export is refused", emu.send(RECORD, first[:-1])[1] == BAD_LENGTH)
    check("record: nothing was taken from the refused ones", nothing_signed(emu, STOPPED))
    sw = ask(emu, RECORD, first, "Reject")[1]
    check("record: an import can be rejected, and the key stays stopped", sw == DENIED and nothing_signed(emu, STOPPED))
    _, sw, seen = ask(emu, RECORD, first)
    check("record: its own export starts the key again, the screen shows the record",
          sw == 0x9000 and record(seen) == imported + ("source11,target12", "slot100"), str(seen))
    check("record: what was signed before the export is still refused",
          emu.send(ATTEST, vote(key, root, 11, 12))[1] == SLASHABLE and emu.send(BLOCK, block(100))[1] == SLASHABLE)
    check("record: the next vote and the next block are signed",
          emu.send(ATTEST, vote(key, root, 12, 13))[1] == 0x9000 and emu.send(BLOCK, block(101))[1] == 0x9000)
    _, sw, seen = ask(emu, RECORD, first)
    check("record: an older export given to the same install does not lower its record",
          sw == 0x9000 and record(seen) == imported + ("source12,target13", "slot101")
          and emu.send(ATTEST, vote(key, root, 12, 13))[1] == SLASHABLE, str(seen))
    second, sw, _ = ask(emu, EXPORT, number)
    assert sw == 0x9000, hex(sw)
    emu.stop()

    # An update: the app comes back with an empty memory, on the same recovery phrase.
    emu = Emulator(started=False)
    check("record: after an update, no export is taken before the network is enabled",
          emu.send(RECORD, second)[1] == NOT_ENABLED)
    assert emu.enable(root)[0] == 0x9000
    check("record: after an update the key signs nothing", nothing_signed(emu, NOT_STARTED))
    check("record: after an update, an export with its tag changed is still refused",
          emu.send(RECORD, flipped(second, 139))[1] == BAD_IMPORT)
    _, sw, seen = ask(emu, RECORD, second)
    check("record: after an update the app takes its own export back",
          sw == 0x9000 and record(seen) == imported + ("source12,target13", "slot101"), str(seen))
    refused = [emu.send(ATTEST, vote(key, root, source, target))[1] == SLASHABLE
               for source, target in ((12, 13), (11, 14), (10, 11))]
    check("record: it refuses what the key signed before the update",
          all(refused) and emu.send(BLOCK, block(101))[1] == SLASHABLE, str(refused))
    check("record: and signs the next vote", emu.send(ATTEST, vote(key, root, 13, 14))[1] == 0x9000)
    emu.stop()

    other = Emulator(started=False, phrase=OTHER_PHRASE)
    assert other.enable(root)[0] == 0x9000
    check("record: a device with another recovery phrase refuses the export",
          other.pubkey(key) != second[4:52] and other.send(RECORD, second)[1] == BAD_IMPORT)
    other.stop()

    # What the app can't see. After an update its memory is empty, so an export older than the
    # last one is taken as well, and the vote signed after it is signed again. The screen shows
    # the record it brings: the operator compares it with what the export screen showed.
    emu = Emulator(started=False)
    assert emu.enable(root)[0] == 0x9000
    _, sw, seen = ask(emu, RECORD, first)
    check("record: after an update an older export is taken too, and only its screen tells",
          sw == 0x9000 and record(seen) == imported + ("source11,target12", "slot100")
          and emu.send(ATTEST, vote(key, root, 12, 13))[1] == 0x9000, str(seen))
    emu.stop()

    # An update with the export lost. A press can't know that a key has a past: started as new,
    # this one signs again what it signed.
    emu = Emulator(started=False)
    assert emu.enable(root)[0] == 0x9000
    sw = ask(emu, START, number)[1]
    check("record: started as new after an update, a key with a past signs its last vote again",
          sw == 0x9000 and emu.send(ATTEST, vote(key, root, 12, 13))[1] == 0x9000)
    emu.stop()

    # So a key can be started from a floor: the last vote and the last block it signed, as noted
    # on the export screen or as a beacon explorer shows them for the validator.
    emu = Emulator(started=False)
    check("floor: refused before a network is enabled", emu.send(START, floor(12, 13, 101))[1] == NOT_ENABLED)
    assert emu.enable(root)[0] == 0x9000
    check("floor: one read on another network is refused",
          emu.send(START, floor(12, 13, 101, network=flipped(root, 5)))[1] == NOT_ENABLED)
    bad = {"nothing in it": floor(flags=0), "no flag": floor(12, 13, 101, flags=0),
           "an unknown flag": floor(12, 13, 101, flags=4),
           "a source above its target": floor(14, 13, 101), "a vote without its flag": floor(12, 13, 101, flags=2),
           "a block without its flag": floor(12, 13, 101, flags=1),
           "a number too long for the screen": floor(12, 10 ** 12, 101)}
    for name, data in bad.items():
        check(f"floor: one with {name} is refused", emu.send(START, data)[1] == BAD_IMPORT)
    check("floor: a cut one is refused", emu.send(START, floor(12, 13, 101)[:-1])[1] == BAD_LENGTH)
    sw = ask(emu, START, floor(12, 13, 101), "Reject")[1]
    check("floor: a start from a floor can be rejected, and the key signs nothing",
          sw == DENIED and nothing_signed(emu, NOT_STARTED))
    _, sw, seen = ask(emu, START, floor(12, 13, 101))
    check("floor: a press starts the key from the floor that the screen shows",
          sw == 0x9000 and record(seen) == (floored, str(key), "source12,target13", "slot101"), str(seen))
    refused = [emu.send(ATTEST, vote(key, root, source, target))[1] == SLASHABLE
               for source, target in ((12, 13), (11, 14), (10, 11))]
    check("floor: the key refuses the vote of the floor, one that surrounds it, an older one, and the block",
          all(refused) and emu.send(BLOCK, block(101))[1] == SLASHABLE, str(refused))
    check("floor: it signs the next vote and the next block",
          emu.send(ATTEST, vote(key, root, 13, 14))[1] == 0x9000 and emu.send(BLOCK, block(102))[1] == 0x9000)
    check("floor: a started key takes no floor", emu.send(START, floor(50, 51, 500))[1] == BAD_KEY)

    votes_only, blocks_only, held = key + 1, key + 2, key + 3
    _, sw, seen = ask(emu, START, floor(12, 13, flags=1, who=votes_only))
    check("floor: one for the votes alone leaves the blocks free",
          sw == 0x9000 and record(seen) == (floored, str(votes_only), "source12,target13", "nonesigned")
          and emu.send(ATTEST, vote(votes_only, root, 12, 13))[1] == SLASHABLE
          and emu.send(BLOCK, block_of(votes_only, 5))[1] == 0x9000, str(seen))
    _, sw, seen = ask(emu, START, floor(slot=101, flags=2, who=blocks_only))
    check("floor: one for the blocks alone leaves the votes free",
          sw == 0x9000 and record(seen) == (floored, str(blocks_only), "nonesigned", "slot101")
          and emu.send(BLOCK, block_of(blocks_only, 101))[1] == SLASHABLE
          and emu.send(ATTEST, vote(blocks_only, root, 1, 2))[1] == 0x9000, str(seen))
    # A record this install already holds for the key (put there by the test command).
    assert emu.send(IMPORT, struct.pack(">I", held) + b"\1\1" + le(300) + le(20) + le(21) + root)[1] == 0x9000
    _, sw, seen = ask(emu, START, floor(12, 13, 101, who=held))
    check("floor: one below the record of this install does not lower it",
          sw == 0x9000 and record(seen) == (floored, str(held), "source20,target21", "slot300")
          and emu.send(ATTEST, vote(held, root, 19, 22))[1] == SLASHABLE
          and emu.send(BLOCK, block_of(held, 300))[1] == SLASHABLE, str(seen))
    emu.stop()
    emu = Emulator(fresh=False)
    check("floor: the record it left is kept after a restart",
          emu.send(ATTEST, vote(key, root, 13, 14))[1] == SLASHABLE
          and emu.send(ATTEST, vote(key, root, 14, 15))[1] == 0x9000)
    emu.stop()


def tool(emu, args, choice="Approve"):
    """The daemon run for one of its commands on a key's record, and the press it waits for: its
    exit code, what it printed, what it wrote to stderr, and the screens of the question, if any."""
    # An emulator just started may not have drawn its first screen yet: the question is the first
    # screen after it, and a press before it lands on the app's menu.
    emu.wait_screen(HOME, 10)
    emu.sock.close()  # the daemon takes the device for the length of the command
    proc = subprocess.Popen([os.environ["DAEMON"], "--device", f"127.0.0.1:{emu.apdu}"] + args,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    seen = []
    for _ in range(300):
        if proc.poll() is not None:
            break
        shown = emu.screen()
        if shown and not any(t in shown for t in HOME):
            seen = emu.choose(choice)
            break
        time.sleep(0.1)
    out, err = proc.communicate(timeout=60)
    emu.sock = socket.create_connection(("127.0.0.1", emu.apdu), timeout=60)
    return proc.returncode, out, err, seen


def test_record_files():
    """The daemon's commands for a derived key's record, a press each: the export written as an
    EIP-3076 file and as the device's own, taken back after an update, and a key started from the
    floor of an EIP-3076 file."""
    if not os.environ.get("DAEMON"):
        print("skip the record files: DAEMON is not set")
        return
    root, key = secrets.token_bytes(32), 5
    folder = f"{WORK}-files"
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    name = f"{folder}/key{key}"
    last_block = header(key, b"\0\0\0\1", root) + le(100) + le(0) + secrets.token_bytes(96)

    emu = Emulator(started=False)
    code, _, err, seen = tool(emu, ["--enable-network", "0x" + root.hex()])
    check("files: a network enabled by the daemon, after a press",
          code == 0 and seen and seen[0] == "Enable / auto signing"
          and emu.send(ATTEST, vote(key, root, 1, 2))[1] == NOT_STARTED, err + str(seen))
    pubkey = emu.pubkey(key)
    code, _, err, seen = tool(emu, ["--start-new-key", str(key)])
    check("files: a key started as new by the daemon, after a press",
          code == 0 and seen and seen[0] == "Start key / as new" and emu.send(ATTEST, vote(key, root, 10, 11))[1] == 0x9000, err)
    assert emu.send(BLOCK, last_block)[1] == 0x9000

    code, out, err, _ = tool(emu, ["--export-record", str(key), "--to", name], "Reject")
    check("files: an export rejected on the device writes nothing, and the key keeps signing",
          code != 0 and "rejected" in err and not glob.glob(name + ".*")
          and emu.send(ATTEST, vote(key, root, 11, 12))[1] == 0x9000, err)
    code, out, err, seen = tool(emu, ["--export-record", str(key), "--to", name])
    expected = {"metadata": {"interchange_format_version": "5", "genesis_validators_root": "0x" + root.hex()},
                "data": [{"pubkey": "0x" + pubkey.hex(), "signed_blocks": [{"slot": "100"}],
                          "signed_attestations": [{"source_epoch": "11", "target_epoch": "12"}]}]}
    written = json.load(open(name + ".json")) if code == 0 else None
    check("files: the export is written as an EIP-3076 file, with the record that the screen showed",
          written == expected and seen[0] == "Export record / and stop key"
          and plain(shown(seen, "Votes")) == "source11,target12" and plain(shown(seen, "Blocks")) == "slot100",
          f"{err} {written}")
    own = bytes.fromhex(open(name + ".record").read()) if code == 0 else b""
    check("files: and as the device's own export, which is printed too",
          len(own) == 141 and own[4:52] == pubkey and own[52:84] == root and out.strip() == own.hex())
    check("files: the key no longer signs", emu.send(ATTEST, vote(key, root, 12, 13))[1] == STOPPED)
    code, _, err, seen = tool(emu, ["--export-record", str(key), "--to", name])
    check("files: an export is not written over an earlier one, and nothing is asked",
          code != 0 and "exists already" in err and not seen, err)
    emu.stop()

    # An update: the device takes its own export back.
    emu = Emulator(started=False)
    assert emu.enable(root)[0] == 0x9000
    code, _, err, seen = tool(emu, ["--import-record", name + ".record"])
    check("files: after an update, the device's own export starts the key from its record",
          code == 0 and seen[0] == "Import record / and start key" and plain(shown(seen, "Votes")) == "source11,target12"
          and emu.send(ATTEST, vote(key, root, 11, 12))[1] == SLASHABLE
          and emu.send(ATTEST, vote(key, root, 12, 13))[1] == 0x9000, err)
    emu.stop()

    # The EIP-3076 file, as another signer would write it: the key starts from its floor.
    emu = Emulator(started=False)
    assert emu.enable(root)[0] == 0x9000
    elsewhere = dict(expected, metadata=dict(expected["metadata"], genesis_validators_root="0x" + secrets.token_bytes(32).hex()))
    json.dump(elsewhere, open(f"{folder}/other-network.json", "w"))
    code, _, err, seen = tool(emu, ["--start-key", str(key), "--from", f"{folder}/other-network.json"])
    check("files: a file of another network is refused by the device before the screen, and the key is not started",
          code != 0 and "another network" in err and not seen
          and emu.send(ATTEST, vote(key, root, 12, 13))[1] == NOT_STARTED, err)
    stranger = dict(expected, data=[dict(expected["data"][0], pubkey="0x" + emu.pubkey(key + 1).hex())])
    json.dump(stranger, open(f"{folder}/other-key.json", "w"))
    code, _, err, seen = tool(emu, ["--start-key", str(key), "--from", f"{folder}/other-key.json"])
    check("files: a file with nothing for the key is refused before the screen",
          code != 0 and "nothing for the key" in err and not seen, err)
    code, _, err, seen = tool(emu, ["--start-key", str(key), "--from", name + ".json"])
    check("files: a key starts from the floor of an EIP-3076 file, which the screen shows",
          code == 0 and seen[0] == "Start key / from a floor" and plain(shown(seen, "Votes")) == "source11,target12"
          and plain(shown(seen, "Blocks")) == "slot100", err)
    refused = [emu.send(ATTEST, vote(key, root, source, target))[1] == SLASHABLE
               for source, target in ((11, 12), (10, 13), (9, 10))]
    check("files: it refuses the vote of the file, one that surrounds it, an older one, and the block",
          all(refused) and emu.send(BLOCK, last_block)[1] == SLASHABLE, str(refused))
    check("files: and signs the next vote", emu.send(ATTEST, vote(key, root, 12, 13))[1] == 0x9000)
    emu.stop()


def test_restart():
    emu = Emulator()
    root = b"\x42" * 32
    assert emu.enable(root)[0] == 0x9000
    assert emu.send(ATTEST, vote(5, root, 10, 11))[1] == 0x9000
    before = emu.send(MARK, struct.pack(">I", 5))[0]
    emu.stop()
    emu = Emulator(fresh=False)
    after = emu.send(MARK, struct.pack(">I", 5))[0]
    check("the record is kept after a restart", before == after and any(after))
    check("a double vote is refused after a restart", emu.send(ATTEST, vote(5, root, 10, 11))[1] == SLASHABLE)
    check("a surround vote is refused after a restart", emu.send(ATTEST, vote(5, root, 9, 12))[1] == SLASHABLE)
    check("the next vote is signed after a restart", emu.send(ATTEST, vote(5, root, 11, 12))[1] == 0x9000)
    emu.stop()


def test_power_cut():
    """A write to flash cut by a power loss. The emulator can't cut one, so the test leaves in the
    saved flash what a cut can leave, by the account of Ledger's own SDK: the page being written
    unreadable, with all it holds. Each copy of a record has a page to itself, and a write goes
    over the older copy."""
    root, key, witness, kept = b"\x42" * 32, 5, 6, 7
    number = struct.pack(">I", key)

    def votes(emu, who, *pairs):
        return [emu.send(ATTEST, vote(who, root, source, target))[1] for source, target in pairs]

    def page_of(data, what):
        """Where the flash page that holds these bytes starts."""
        assert data.count(what) == 1, f"found {data.count(what)} times in the flash"
        return data.find(what) // PAGE * PAGE

    def copies(data, older, latest):
        """The pages of the two copies of a record, from the votes they hold."""
        return [page_of(data, struct.pack("<QQ", *pair)) for pair in (older, latest)]

    def restart(spoiled, fill=lambda page: b"\xff" * PAGE, installed=()):
        """The emulator again, on the flash it saved, where these pages can't be read, and those of
        `installed` are as an install leaves them."""
        data = bytearray(clean)
        for start in spoiled:
            data[start:start + PAGE] = fill(bytes(data[start:start + PAGE]))
        for start in installed:
            data[start:start + PAGE] = bytes(PAGE)
        open(path, "wb").write(data)
        return Emulator(fresh=False)

    emu = Emulator()
    assert emu.enable(root)[0] == 0x9000
    assert votes(emu, key, (10, 11), (11, 12)) == [0x9000] * 2  # two writes: one on each copy
    assert votes(emu, witness, (20, 21)) == [0x9000]
    # A derived key with an export of its record.
    assert votes(emu, kept, (30, 31), (31, 32)) == [0x9000] * 2
    export, sw, _ = ask(emu, EXPORT, struct.pack(">I", kept))
    assert sw == 0x9000
    # A share in a slot, which has signed since the point its import gave.
    emu.write(GET_IMPORT_KEY)
    emu.choose("Approve")
    secret = secrets.randbelow(curve_order - 1) + 1
    share = seal_share(emu.answer()[0], 0, 1, G1_to_pubkey(multiply(G1, secret)), secret, source=40, target=41, flags=1)
    emu.write(IMPORT_SHARE, share)
    emu.choose("Approve")
    assert emu.answer()[1] == 0x9000 and votes(emu, SLOT, (41, 42)) == [0x9000]
    record = emu.send(MARK, number)
    emu.stop()
    (path,) = glob.glob(f"{emu.work}/*nvram*")
    clean = open(path, "rb").read()

    def alone(start):
        """Nothing on this page but one short run of bytes."""
        used = [i for i, b in enumerate(clean[start:start + PAGE]) if b]
        return bool(used) and used[-1] - used[0] < 64

    kept_twice = all(clean.count(struct.pack("<QQ", *pair)) == 1 for pair in ((10, 11), (11, 12)))
    check("power cut: the flash holds two copies of a record, the latest and the one before", kept_twice)
    if not kept_twice:
        return
    older, latest = copies(clean, (10, 11), (11, 12))
    check("power cut: each copy has a flash page to itself", older != latest and alone(older) and alone(latest))

    fills = (("erased", lambda page: b"\xff" * PAGE),
             ("filled with noise", lambda page: secrets.token_bytes(PAGE)),
             ("half written", lambda page: bytes(b if i % 2 else 0xFF for i, b in enumerate(page))))
    for name, fill in fills:
        emu = restart([older], fill)
        check(f"power cut: a copy of a record left {name} changes nothing on the first screen",
              "is ready" in emu.wait_screen(HOME, 10))
        ok = (emu.send(MARK, number) == record and votes(emu, key, (11, 12), (10, 13), (3, 4)) == [SLASHABLE] * 3
              and votes(emu, witness, (20, 21)) == [SLASHABLE])
        check(f"power cut: the page being written is left {name}: the record is the one before the write", ok)
        if name != fills[-1][0]:
            emu.stop()
    check("power cut: the next vote is signed, over the copy that can't be read", votes(emu, key, (12, 13)) == [0x9000])
    emu.stop()
    emu = Emulator(fresh=False)
    check("power cut: and it is kept after a restart", votes(emu, key, (12, 13), (13, 14)) == [SLASHABLE, 0x9000])
    emu.stop()

    # The page of the derived keys' states, cut short while it was written for any of them. Without
    # a check over that page, a key never started could read as started (formal/Record.tla).
    states = bytearray([1] * 32)
    states[kept] = 2
    state_page = page_of(clean, bytes(states) + struct.pack("<I", fnv1a(states)))
    check("power cut: the states of the derived keys have a page to themselves, with a check", alone(state_page))
    for name, fill in fills:
        emu = restart([state_page], fill)
        check(f"power cut: the page of states left {name}: the first screen says that the keys need their records back",
              emu.wait_screen(HOME, 10) == NEED_RECORDS)
        answers = votes(emu, key, (12, 13)) + votes(emu, witness, (21, 22)) + votes(emu, kept, (32, 33)) + [
            emu.send(EXPORT, number)[1], emu.send(EXPORT, struct.pack(">I", kept))[1]]
        ok = (answers == [NOT_STARTED] * 5 and emu.send(MARK, number) == (record[0][:32] + b"\0", 0x9000)
              and votes(emu, SLOT, (42, 43)) == [0x9000])
        check(f"power cut: the page of states left {name}: no derived key signs or gives its record, each keeps "
              "its record, and a share still signs", ok, str([hex(sw) for sw in answers]))
        if name != fills[-1][0]:
            emu.stop()
    _, sw, seen = ask(emu, START, number)
    check("power cut: a press starts such a key again, from the record it kept, shown on the screen",
          sw == 0x9000 and plain(shown(seen, "Votes")) == "source11,target12"
          and votes(emu, key, (11, 12), (12, 13)) == [SLASHABLE, 0x9000], str(seen))
    _, sw, seen = ask(emu, RECORD, export)
    check("power cut: a key that was stopped takes its record back from its export",
          sw == 0x9000 and plain(shown(seen, "Votes")) == "source31,target32"
          and votes(emu, kept, (31, 32), (32, 33)) == [SLASHABLE, 0x9000], str(seen))
    check("power cut: a key not started again still signs nothing", votes(emu, witness, (21, 22)) == [NOT_STARTED])
    check("power cut: once the page of states is written again, the first screen is the usual one",
          "is ready" in emu.wait_screen(HOME))
    emu.stop()

    # The mark: written once, on a page of its own, before the first write over a page of states
    # that reads. A first write of that page, cut short, loses no started key; a cut of the mark's
    # own write leaves the page of states as it was.
    once = page_of(clean, struct.pack("<I", 0x4B455953))
    check("power cut: the mark has a page to itself", alone(once))
    for name, fill in fills:
        emu = restart([once], fill)
        check(f"power cut: the write of the mark cut, left {name}: the first screen is the usual one, and the "
              "keys sign", "is ready" in emu.wait_screen(HOME, 10)
              and votes(emu, key, (12, 13)) + votes(emu, witness, (21, 22)) == [0x9000] * 2)
        if name != fills[-1][0]:
            emu.stop()
    _, sw, _ = ask(emu, RECORD, export)
    emu.stop()
    data = open(path, "rb").read()
    check("power cut: the next write of the page of states writes the mark again",
          sw == 0x9000 and data[once:once + 4] == struct.pack("<I", 0x4B455953))
    for name, fill in fills:
        emu = restart([state_page], fill, installed=[once])
        check(f"power cut: the first write of the page of states cut, left {name}: the first screen is the "
              "usual one, and no derived key signs", "is ready" in emu.wait_screen(HOME, 10)
              and votes(emu, key, (12, 13)) + votes(emu, witness, (21, 22)) == [NOT_STARTED] * 2)
        if name != fills[-1][0]:
            emu.stop()
    sw = ask(emu, START, number)[1]
    check("power cut: a press starts the key, from the record it kept",
          sw == 0x9000 and votes(emu, key, (11, 12), (12, 13)) == [SLASHABLE, 0x9000])
    emu.stop()
    data = open(path, "rb").read()
    check("power cut: a write over a page of states that did not read writes no mark", data[once:once + PAGE] == bytes(PAGE))
    emu = Emulator(fresh=False)
    sw = ask(emu, START, struct.pack(">I", witness))[1]
    check("power cut: a second press starts another key", sw == 0x9000 and votes(emu, witness, (21, 22)) == [0x9000])
    emu.stop()
    data = bytearray(open(path, "rb").read())
    check("power cut: that write, over a page that read, wrote the mark first",
          data[once:once + 4] == struct.pack("<I", 0x4B455953))
    data[state_page:state_page + PAGE] = b"\xff" * PAGE
    open(path, "wb").write(data)
    emu = Emulator(fresh=False)
    check("power cut: a page of states spoiled after it brings the warning",
          emu.wait_screen(HOME, 10) == NEED_RECORDS and votes(emu, key, (13, 14)) == [NOT_STARTED])
    emu.stop()

    # Not what one cut leaves: no copy of these records can be read any more.
    emu = restart(copies(clean, (10, 11), (11, 12)) + copies(clean, (30, 31), (31, 32)) + copies(clean, (40, 41), (41, 42)))
    head = header(key, b"\0\0\0\1", root)
    refused = votes(emu, key, (3, 4), (12, 13)) + [emu.send(BLOCK, head + le(900) + le(0) + secrets.token_bytes(96))[1],
                                                   emu.send(MARK, number)[1]]
    check("power cut: a key with no copy of its record left signs no vote and no block, old or new",
          refused == [UNREADABLE] * 4, str([hex(sw) for sw in refused]))
    if refused != [UNREADABLE] * 4:
        emu.stop()
        return
    check("power cut: and its record is not exported", emu.send(EXPORT, number)[1] == UNREADABLE)
    check("power cut: it still signs what has no record", emu.send(RANDAO, head + le(1))[1] == 0x9000)
    check("power cut: the other keys keep their records", votes(emu, witness, (20, 21), (21, 22)) == [SLASHABLE, 0x9000])
    _, sw, seen = ask(emu, RECORD, export)
    check("power cut: a derived key in that state takes its record back from its export, shown on the screen",
          sw == 0x9000 and plain(shown(seen, "Votes")) == "source31,target32"
          and votes(emu, kept, (31, 32), (32, 33)) == [SLASHABLE, 0x9000], str(seen))
    check("power cut: a slot in that state signs no vote", votes(emu, SLOT, (42, 43)) == [UNREADABLE])
    emu.write(IMPORT_SHARE, share)
    seen = emu.choose("Approve")
    check("power cut: it takes its share again as a new device does, from the point its screen shows",
          emu.answer()[1] == 0x9000 and plain(shown(seen, "Not before")) == "source40,target41,slot0"
          and votes(emu, SLOT, (40, 41), (42, 43)) == [SLASHABLE, 0x9000], str(seen))
    emu.stop()

    emu = restart([page_of(clean, root)])
    first = votes(emu, key, (12, 13)) + votes(emu, witness, (21, 22))
    check("power cut: the page of the settings can't be read: nothing is signed until the network is enabled again, "
          "and the records are still there",
          first == [NOT_ENABLED] * 2 and emu.enable(root)[0] == 0x9000
          and votes(emu, key, (11, 12), (12, 13)) == [SLASHABLE, 0x9000], str([hex(sw) for sw in first]))
    emu.stop()


def http(method, url, body=None, accept=None):
    headers = {"Content-Type": "application/json"}
    if accept:
        headers["Accept"] = accept
    data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method=method, data=data, headers=headers), timeout=120) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_daemon():
    """The API examples again, as HTTP requests to the daemon, which holds the device."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the daemon: DAEMON is not set")
        return
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    examples = doc["post"]["requestBody"]["content"]["application/json"]["examples"]
    roots = {e["value"]["fork_info"]["genesis_validators_root"] for e in examples.values() if "fork_info" in e["value"]}
    assert len(roots) == 1, roots
    root = unhex(roots.pop())
    r = examples["VALIDATOR_REGISTRATION"]["value"]["validator_registration"]
    fee, gas, stamp = unhex(r["fee_recipient"]), int(r["gas_limit"]), int(r["timestamp"])
    published = unhex(examples["VALIDATOR_REGISTRATION"]["value"]["signingRoot"])
    genesis = next(x for x in (bytes(4), b"\0\0\0\1") if registration_root(fee, gas, stamp, unhex(r["pubkey"]), x) == published)
    # The device approves one fee recipient and one gas limit for both: those of Gloas's example of a
    # proposer's preferences, which has the registration's recipient.
    preferences = examples["PROPOSER_PREFERENCES (GLOAS)"]["value"]["proposer_preferences"]["data"]
    assert unhex(preferences["fee_recipient"]) == fee
    gas = int(preferences["target_gas_limit"])

    emu = Emulator()
    assert emu.enable(root)[0] == 0x9000
    emu.write(SET_FEE, fee + le(gas))
    emu.choose("Approve")
    assert emu.answer()[1] == 0x9000
    emu.sock.close()  # the daemon takes the device from here

    url = "http://127.0.0.1:9100"
    log = open(f"{WORK}/daemon.log", "w")
    # The network of the examples has one fork version: for its exit, that is Capella's.
    capella = unhex(examples["VOLUNTARY_EXIT"]["value"]["fork_info"]["fork"]["current_version"])
    daemon = subprocess.Popen([exe, "--device", "127.0.0.1:9999", "--listen", "127.0.0.1:9100", "--keys", "32",
                               "--genesis-fork-version", "0x" + genesis.hex(),
                               "--genesis-validators-root", "0x" + root.hex(),
                               "--capella-fork-version", "0x" + capella.hex()], stdout=log, stderr=log)
    try:
        for _ in range(200):
            time.sleep(0.25)
            if daemon.poll() is not None:
                raise SystemExit(f"the daemon stopped, see {WORK}/daemon.log")
            try:
                if http("GET", url + "/upcheck")[0] == 200:
                    break
            except OSError:
                continue
        else:
            raise SystemExit("the daemon did not start")
        keys = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])
        check("daemon: lists the device's keys", len(keys) == 32 and len(set(keys)) == 32)
        signed, used = 0, {}
        for n, (name, example) in enumerate(examples.items()):
            v = dict(example["value"])
            key = used[name] = keys[n]
            pk, expected = unhex(key), unhex(v["signingRoot"]) if "signingRoot" in v else None
            header_only = v["type"] not in ("BLOCK", "BLOCK_V2") or "block_header" in v.get("beacon_block", {})
            signable = "fork_info" in v and expected is not None and header_only
            if v["type"] == "VALIDATOR_REGISTRATION":
                v["validator_registration"] = dict(r, pubkey=key, gas_limit=str(gas))
                expected, signable = registration_root(fee, gas, stamp, pk, genesis), True
            elif v["type"] == "PAYLOAD_ATTESTATION_MESSAGE":
                m = v["payload_attestation_message"]["data"]
                version = version_of(v["fork_info"]["fork"], int(m["slot"]) // 32)
                expected, signable = ptc_root(unhex(m["beacon_block_root"]), m["slot"], m["payload_present"],
                                              m["blob_data_available"], version, root), True
            elif v["type"] == "PROPOSER_PREFERENCES":
                m = v["proposer_preferences"]["data"]
                version = version_of(v["fork_info"]["fork"], int(m["proposal_slot"]) // 32)
                expected = preferences_root(unhex(m["dependent_root"]), m["proposal_slot"], m["validator_index"],
                                            unhex(m["fee_recipient"]), m["target_gas_limit"], version, root)
                signable = True
            target = f"{url}/api/v1/eth2/sign/{key}"
            if v["type"] == "VOLUNTARY_EXIT":
                answer = []
                thread = threading.Thread(target=lambda: answer.append(http("POST", target, v, "application/json")))
                thread.start()
                time.sleep(0.5)
                emu.choose("Approve")
                thread.join(120)
                status, body = answer[0]
            else:
                status, body = http("POST", target, v, "application/json")
            if not signable:
                check(f"daemon: {name} is refused as a bad request", status == 400, f"{status} {body[:70]}")
                continue
            ok = status == 200 and bls.Verify(pk, expected, unhex(json.loads(body)["signature"]))
            check(f"daemon: {name}", ok, "" if ok else f"{status} {body[:80]}")
            signed += ok
        check("daemon: examples signed", signed >= 25, f"{signed} examples")
        # The example of an envelope is another builder's: built by the proposer, it is signed. The
        # payload and the requests are hashed by the daemon, and the envelope here from their roots.
        v = examples["EXECUTION_PAYLOAD_ENVELOPE (GLOAS)"]["value"]
        e = dict(v["execution_payload_envelope"]["data"], builder_index=str(SELF_BUILD))
        own = dict(v, execution_payload_envelope={"version": "GLOAS", "data": e})
        with open(f"{WORK}/envelope.json", "w") as out:
            json.dump([{"ExecutionPayload": e["payload"]}, {"ExecutionRequests": e["execution_requests"]}], out)
        payload, requests = (unhex(line) for line in subprocess.run(
            [exe, "--ssz-roots", f"{WORK}/envelope.json"], capture_output=True, text=True, check=True).stdout.split())
        version = version_of(v["fork_info"]["fork"], int(e["payload"]["slot_number"]) // 32)
        expected = envelope_root(payload, requests, SELF_BUILD, unhex(e["beacon_block_root"]),
                                 unhex(e["parent_beacon_block_root"]), version, root)
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[0]}", own, "application/json")
        ok = status == 200 and bls.Verify(unhex(keys[0]), expected, unhex(json.loads(body)["signature"]))
        check("daemon: the example's envelope, built by the proposer, is signed", ok, "" if ok else f"{status} {body[:80]}")
        # A full block's transactions run to megabytes: here 1 MiB, 2 MiB written in hex, more than
        # the 1 MiB of request the daemon once read.
        heavy = dict(e, payload=dict(e["payload"], transactions=["0x" + secrets.token_hex(65536) for _ in range(16)]))
        with open(f"{WORK}/heavy.json", "w") as out:
            json.dump([{"ExecutionPayload": heavy["payload"]}], out)
        heavy_root = unhex(subprocess.run([exe, "--ssz-roots", f"{WORK}/heavy.json"], capture_output=True, text=True,
                                          check=True).stdout.strip())
        expected = envelope_root(heavy_root, requests, SELF_BUILD, unhex(e["beacon_block_root"]),
                                 unhex(e["parent_beacon_block_root"]), version, root)
        big = dict(own, execution_payload_envelope={"version": "GLOAS", "data": heavy})
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[0]}", big, "application/json")
        ok = status == 200 and bls.Verify(unhex(keys[0]), expected, unhex(json.loads(body)["signature"]))
        check(f"daemon: an envelope of {len(json.dumps(big)) >> 20} MiB is signed", ok, "" if ok else f"{status} {body[:80]}")
        later = dict(own, execution_payload_envelope={"version": "HEZE", "data": e})
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[0]}", later, "application/json")
        check("daemon: an envelope under a fork's name the daemon does not know is 400", status == 400, f"{status} {body[:80]}")
        v = examples["PAYLOAD_ATTESTATION_MESSAGE (GLOAS)"]["value"]
        bare = dict(v, payload_attestation_message=v["payload_attestation_message"]["data"])
        m = bare["payload_attestation_message"]
        expected = ptc_root(unhex(m["beacon_block_root"]), m["slot"], m["payload_present"], m["blob_data_available"],
                            version_of(v["fork_info"]["fork"], int(m["slot"]) // 32), root)
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[1]}", bare, "application/json")
        ok = status == 200 and bls.Verify(unhex(keys[1]), expected, unhex(json.loads(body)["signature"]))
        check("daemon: a payload timeliness vote that names no fork is signed", ok, "" if ok else f"{status} {body[:80]}")
        flags = dict(m, payload_present="yes")
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[1]}", dict(bare, payload_attestation_message=flags))
        check("daemon: a payload timeliness vote whose boolean is not one is 400", status == 400, f"{status} {body[:80]}")
        v = examples["PROPOSER_PREFERENCES (GLOAS)"]["value"]
        p = v["proposer_preferences"]["data"]
        other = dict(v, proposer_preferences={"version": "GLOAS", "data": dict(p, target_gas_limit=str(gas + 1))})
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[2]}", other)
        check("daemon: preferences with another gas limit than the approved one are 400", status == 400, f"{status} {body[:80]}")
        # Lighthouse names no fork in an aggregate request: the daemon reads the layout from its shape.
        bare = 0
        for name, example in examples.items():
            v = example["value"]
            if v["type"] != "AGGREGATE_AND_PROOF_V2" or v["aggregate_and_proof"]["version"] not in ("ELECTRA", "FULU"):
                continue
            twin = dict(v, type="AGGREGATE_AND_PROOF", aggregate_and_proof=v["aggregate_and_proof"]["data"])
            status, body = http("POST", f"{url}/api/v1/eth2/sign/{used[name]}", twin, "application/json")
            ok = status == 200 and bls.Verify(unhex(used[name]), unhex(v["signingRoot"]), unhex(json.loads(body)["signature"]))
            check(f"daemon: {name} without the fork's name, as Lighthouse sends it", ok, "" if ok else f"{status} {body[:80]}")
            bare += ok
        check("daemon: aggregates that name no fork signed", bare == 2, f"{bare} aggregates")
        # Nimbus's validator client names the fork in small letters and sends no signing root:
        # only the layout the daemon picks decides what the device signs.
        small = 0
        for name, example in examples.items():
            v = example["value"]
            if v["type"] != "AGGREGATE_AND_PROOF_V2" or v["aggregate_and_proof"]["version"] not in ("ELECTRA", "FULU"):
                continue
            named = dict(v["aggregate_and_proof"], version=v["aggregate_and_proof"]["version"].lower())
            twin = {field: value for field, value in dict(v, aggregate_and_proof=named).items() if field != "signingRoot"}
            status, body = http("POST", f"{url}/api/v1/eth2/sign/{used[name]}", twin, "application/json")
            ok = status == 200 and bls.Verify(unhex(used[name]), unhex(v["signingRoot"]), unhex(json.loads(body)["signature"]))
            check(f"daemon: {name} with the fork's name in small letters and no signing root, as Nimbus sends it",
                  ok, "" if ok else f"{status} {body[:80]}")
            small += ok
            unknown = dict(twin, aggregate_and_proof=dict(named, version="heze"))
            status, body = http("POST", f"{url}/api/v1/eth2/sign/{used[name]}", unknown, "application/json")
            check(f"daemon: {name} under a fork's name the daemon does not know is 400", status == 400,
                  f"{status} {body[:80]}")
        check("daemon: aggregates that name the fork in small letters signed", small == 2, f"{small} aggregates")
        # A deposit for one of the device's keys, approved on the screen. The examples' network is
        # not one the device knows by name: the daemon has it from its options.
        d = dict(examples["DEPOSIT"]["value"]["deposit"], pubkey=keys[3], genesis_fork_version="0x" + genesis.hex(),
                 withdrawal_credentials="0x01" + "00" * 11 + fee.hex(), amount=str(32 * 10**9))
        deposit = {"type": "DEPOSIT", "deposit": d}
        answer = []
        thread = threading.Thread(target=lambda: answer.append(
            http("POST", f"{url}/api/v1/eth2/sign/{keys[3]}", deposit, "application/json")))
        thread.start()
        time.sleep(0.5)
        seen = emu.choose("Approve")
        thread.join(120)
        status, body = answer[0]
        expected = deposit_root(unhex(keys[3]), unhex(d["withdrawal_credentials"]), 32 * 10**9, genesis)
        ok = status == 200 and bls.Verify(unhex(keys[3]), expected, unhex(json.loads(body)["signature"]))
        check("daemon: a deposit for one of the device's keys is signed once approved, the network shown by its version",
              ok and shown(seen, "Network").lower() == "genesis fork 0x" + genesis.hex(), "" if ok else f"{status} {body[:80]}")
        elsewhere = dict(deposit, deposit=dict(d, genesis_fork_version="0x12345678"))
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[3]}", elsewhere)
        check("daemon: a deposit under a genesis fork version the daemon does not know is 400, and says what to give",
              status == 400 and "--genesis-validators-root" in body, f"{status} {body[:80]}")
        other = dict(deposit, deposit=dict(d, pubkey=keys[4]))
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{keys[3]}", other)
        check("daemon: a deposit for another key than the one asked is 400", status == 400, f"{status} {body[:80]}")
        again = examples["ATTESTATION"]["value"]
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{used['ATTESTATION']}", again)
        check("daemon: the same attestation again is 412", status == 412, f"{status} {body[:60]}")
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{used['RANDAO_REVEAL']}", examples["RANDAO_REVEAL"]["value"])
        check("daemon: plain text when JSON is not asked for", status == 200 and body.startswith("0x") and len(body) == 194)
        check("daemon: an unknown key is 404", http("POST", f"{url}/api/v1/eth2/sign/0x{'ab' * 48}", again)[0] == 404)
        check("daemon: a body that is not JSON is 400", http("POST", f"{url}/api/v1/eth2/sign/{keys[0]}", b"{")[0] == 400)
        other = dict(again, fork_info=dict(again["fork_info"], genesis_validators_root="0x" + "11" * 32))
        check("daemon: another network is not signed", http("POST", f"{url}/api/v1/eth2/sign/{keys[31]}", other)[0] == 500)
    finally:
        daemon.terminate()
        daemon.wait(20)
        emu.stop()


def test_exit_version():
    """Since Deneb the chain checks an exit under Capella's fork version, whatever the fork of the
    day (EIP-7044). Some validator clients send that version, others send the fork of the day and
    leave the rule to the signer. The daemon gives the device Capella's version in both cases."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the fork version of an exit: DAEMON is not set")
        return
    url, epoch, index = "http://127.0.0.1:9100", 420000, 123456
    arguments = ["--device", "127.0.0.1:9999", "--listen", "127.0.0.1:9100", "--keys", "1"]
    shapes = {
        "the fork of the day, as Prysm sends it": ("0x05000000", "0x06000000", "411392"),
        "Capella's version twice, as Lighthouse and Lodestar send it": ("0x03000000", "0x03000000", str(epoch)),
    }

    def request(previous, current, since, root):
        fork = {"previous_version": previous, "current_version": current, "epoch": since}
        return {"type": "VOLUNTARY_EXIT", "fork_info": {"fork": fork, "genesis_validators_root": "0x" + root.hex()},
                "voluntary_exit": {"epoch": str(epoch), "validator_index": str(index)}}

    def valid_under(version, root, body):
        signing_root = sha(sha(pad(le(epoch)), pad(le(index))), domain(b"\4\0\0\0", version, root))
        return bls.Verify(unhex(key), signing_root, unhex(json.loads(body)["signature"]))

    def approved(body, choice="Approve"):
        answer = []
        target = f"{url}/api/v1/eth2/sign/{key}"
        thread = threading.Thread(target=lambda: answer.append(http("POST", target, body, "application/json")))
        thread.start()
        time.sleep(0.5)
        emu.choose(choice)
        thread.join(120)
        return answer[0]

    emu = Emulator()
    assert emu.enable(MAINNET)[0] == 0x9000
    emu.sock.close()  # the daemon takes the device from here
    daemon = start_daemon(exe, arguments, url, "daemon.log")
    try:
        key = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])[0]
        for name, shape in shapes.items():
            status, body = approved(request(*shape, MAINNET))
            check(f"exit: on Mainnet, a request with {name}, is signed under Capella's version",
                  status == 200 and valid_under(bytes.fromhex("03000000"), MAINNET, body), f"{status} {body[:80]}")
        daemon.terminate()
        daemon.wait(20)

        # A network the daemon does not know: Capella's version is given when it starts.
        other, version = secrets.token_bytes(32), secrets.token_bytes(4)
        emu.sock = socket.create_connection(("127.0.0.1", emu.apdu), timeout=60)
        assert emu.enable(other)[0] == 0x9000
        emu.sock.close()
        daemon = start_daemon(exe, arguments, url, "daemon.log")
        status, body = http("POST", f"{url}/api/v1/eth2/sign/{key}", request(*shapes[next(iter(shapes))], other))
        check("exit: on a network it does not know, the daemon asks for Capella's version and sends the device nothing",
              status == 400 and "--capella-fork-version" in body and "is ready" in emu.screen(), f"{status} {body[:80]}")
        daemon.terminate()
        daemon.wait(20)
        daemon = start_daemon(exe, arguments + ["--capella-fork-version", "0x" + version.hex()], url, "daemon.log")
        status, body = approved(request(*shapes[next(iter(shapes))], other))
        check("exit: with that version given, the exit is signed under it",
              status == 200 and valid_under(version, other, body), f"{status} {body[:80]}")
        # Nimbus's validator client asks again after a 500: a rejection must not look like a fault.
        status, body = approved(request(*shapes[next(iter(shapes))], other), "Reject")
        check("exit: rejected on the screen, the daemon answers 403 and the screen is free again",
              status == 403 and "rejected on the device" in body and "is ready" in emu.screen(), f"{status} {body[:80]}")
    finally:
        daemon.terminate()
        emu.stop()


def test_aggregate_without_fork_name():
    """Lighthouse's validator client names no fork in an aggregate request. In Gloas the aggregate
    keeps Electra's shape but is hashed another way, so the daemon tells the two apart by the fork
    version it is signed under: known on Hoodi, given with --gloas-fork-version on another network."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the aggregates that name no fork: DAEMON is not set")
        return
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    examples = {name: e["value"] for name, e in doc["post"]["requestBody"]["content"]["application/json"]["examples"].items()}
    example = examples["AGGREGATE_AND_PROOF_V2 (GLOAS)"]
    m = example["aggregate_and_proof"]["data"]
    g, a = m["aggregate"], m["aggregate"]["data"]
    body = attestation(a["slot"], a["index"], unhex(a["beacon_block_root"]), a["source"]["epoch"],
                       unhex(a["source"]["root"]), a["target"]["epoch"], unhex(a["target"]["root"]))
    parts = (int(m["aggregator_index"]), body, unhex(g["aggregation_bits"]), unhex(g["committee_bits"]),
             unhex(g["signature"]), unhex(m["selection_proof"]))
    url = "http://127.0.0.1:9100"
    arguments = ["--device", "127.0.0.1:9999", "--listen", "127.0.0.1:9100", "--keys", "1"]
    deneb, fulu, gloas = (bytes.fromhex(v) for v in ("50000910", "70000910", "80000910"))
    assert int(a["slot"]) < 32  # the requests below put it under one version or the other by the fork's epoch

    def unnamed(previous, current, since, network):
        """The example's aggregate as Lighthouse sends it: no fork's name, no signing root. Its slot
        is in epoch 0: under `current` when `since` is 0, under `previous` when it is 1."""
        fork = {"previous_version": "0x" + previous.hex(), "current_version": "0x" + current.hex(), "epoch": str(since)}
        return {"type": "AGGREGATE_AND_PROOF", "aggregate_and_proof": m,
                "fork_info": {"fork": fork, "genesis_validators_root": "0x" + network.hex()}}

    def signed_over(request, expected):
        status, answer = http("POST", f"{url}/api/v1/eth2/sign/{key}", request, "application/json")
        ok = status == 200 and bls.Verify(unhex(key), expected, unhex(json.loads(answer)["signature"]))
        return ok, "" if ok else f"{status} {answer[:80]}"

    emu = Emulator()
    assert emu.enable(HOODI)[0] == 0x9000
    emu.sock.close()  # the daemon takes the device from here
    daemon = start_daemon(exe, arguments, url, "daemon.log")
    try:
        key = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])[0]
        check("aggregate: control, Gloas's hashing and Electra's give two roots for the same aggregate",
              aggregate_root(GLOAS, *parts, gloas, HOODI) != aggregate_root(ELECTRA, *parts, gloas, HOODI))
        check("aggregate: on Hoodi, under Gloas's fork version, it is hashed Gloas's way",
              *signed_over(unnamed(fulu, gloas, 0, HOODI), aggregate_root(GLOAS, *parts, gloas, HOODI)))
        check("aggregate: on Hoodi, under Fulu's fork version, it is hashed Electra's way",
              *signed_over(unnamed(fulu, gloas, 1, HOODI), aggregate_root(ELECTRA, *parts, fulu, HOODI)))
        status, answer = http("POST", f"{url}/api/v1/eth2/sign/{key}", unnamed(deneb, deneb, 0, HOODI))
        check("aggregate: on Hoodi, Electra's shape under Deneb's fork version is 400",
              status == 400 and "not a fork this signer knows" in answer, f"{status} {answer[:80]}")
        daemon.terminate()
        daemon.wait(20)

        # The examples' network, which the daemon does not know, has the same fork version for every
        # fork: without the option, the aggregate is hashed Electra's way; with it, Gloas's way.
        network, version = unhex(example["fork_info"]["genesis_validators_root"]), unhex(
            example["fork_info"]["fork"]["current_version"])
        emu.sock = socket.create_connection(("127.0.0.1", emu.apdu), timeout=60)
        assert emu.enable(network)[0] == 0x9000
        emu.sock.close()
        daemon = start_daemon(exe, arguments, url, "daemon.log")
        check("aggregate: on another network, without --gloas-fork-version, it is hashed Electra's way",
              *signed_over(unnamed(version, version, 0, network), aggregate_root(ELECTRA, *parts, version, network)))
        daemon.terminate()
        daemon.wait(20)
        daemon = start_daemon(exe, arguments + ["--gloas-fork-version", "0x" + version.hex()], url, "daemon.log")
        check("aggregate: with --gloas-fork-version, the example's aggregate is signed over its published root",
              *signed_over(unnamed(version, version, 0, network), unhex(example["signingRoot"])))
    finally:
        daemon.terminate()
        emu.stop()


def test_serving_order():
    """The device signs one request at a time, and an exit holds it until the press. The requests
    that come meanwhile wait in the daemon, which then serves a block before a vote asked earlier.
    A client that leaves while its vote waits is not signed for: asked again, the same vote is
    signed, where a vote signed for nobody would stay in the device's record and be refused."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the order of service: DAEMON is not set")
        return
    url, port = "http://127.0.0.1:9100", 9100
    arguments = ["--device", "127.0.0.1:9999", "--listen", f"127.0.0.1:{port}", "--keys", "1"]
    fulu = bytes.fromhex("06000000")
    info = {"fork": {"previous_version": "0x05000000", "current_version": "0x" + fulu.hex(), "epoch": "411392"},
            "genesis_validators_root": "0x" + MAINNET.hex()}
    epoch = 420000

    def exit_request():
        return {"type": "VOLUNTARY_EXIT", "fork_info": info,
                "voluntary_exit": {"epoch": str(epoch), "validator_index": "123456"}}

    def vote_request(target):
        data = {"slot": str(32 * target), "index": "0", "beacon_block_root": "0x" + "22" * 32,
                "source": {"epoch": str(target - 1), "root": "0x" + "33" * 32},
                "target": {"epoch": str(target), "root": "0x" + "44" * 32}}
        return {"type": "ATTESTATION", "fork_info": info, "attestation": data}

    def vote_root(target):
        body = attestation(32 * target, 0, b"\x22" * 32, target - 1, b"\x33" * 32, target, b"\x44" * 32)
        return sha(data_root(body), domain(b"\1\0\0\0", fulu, MAINNET))

    def block_request(slot):
        header = {"slot": str(slot), "proposer_index": "7", "parent_root": "0x" + "55" * 32,
                  "state_root": "0x" + "66" * 32, "body_root": "0x" + "77" * 32}
        return {"type": "BLOCK_V2", "fork_info": info, "beacon_block": {"version": "FULU", "block_header": header}}

    def block_root(slot):
        header = merkle([pad(le(slot)), pad(le(7)), b"\x55" * 32, b"\x66" * 32, b"\x77" * 32], 8)
        return sha(header, domain(b"\0\0\0\0", fulu, MAINNET))

    def asked(body, answers, name):
        """Sends a request from a thread of its own; its answer goes to `answers` with the time it came."""
        def run():
            status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", body, "application/json")
            answers.append((time.monotonic(), name, status, text))
        thread = threading.Thread(target=run)
        thread.start()
        return thread

    def valid(text, root):
        try:
            return bls.Verify(unhex(key), root, unhex(json.loads(text)["signature"]))
        except (ValueError, KeyError):
            return False

    emu = Emulator()
    assert emu.enable(MAINNET)[0] == 0x9000
    emu.sock.close()  # the daemon takes the device from here
    daemon = start_daemon(exe, arguments, url, "order.log")
    try:
        key = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])[0]
        answers = []
        threads = [asked(exit_request(), answers, "exit")]
        time.sleep(0.5)  # the exit is on the screen
        threads.append(asked(vote_request(epoch + 1), answers, "vote"))
        time.sleep(0.3)
        threads.append(asked(block_request(32 * (epoch + 1) + 5), answers, "block"))
        time.sleep(0.3)
        up = http("GET", url + "/upcheck")
        check("order: while an exit waits for its press, nothing else is signed, and the daemon still answers",
              answers == [] and up == (200, "OK"), f"{answers} {up}")
        emu.choose("Approve")
        for thread in threads:
            thread.join(60)
        served = [(name, status) for _, name, status, _ in sorted(answers)]
        texts = {name: text for _, name, _, text in answers}
        check("order: after the press, the block is signed before the vote that came first",
              served == [("exit", 200), ("block", 200), ("vote", 200)]
              and valid(texts["block"], block_root(32 * (epoch + 1) + 5))
              and valid(texts["vote"], vote_root(epoch + 1)), str(served))

        # A client that leaves while its vote waits behind another exit.
        answers = []
        exiting = asked(exit_request(), answers, "exit")
        time.sleep(0.5)
        vote = vote_request(epoch + 2)
        body = json.dumps(vote).encode()
        leaving = socket.create_connection(("127.0.0.1", port))
        leaving.sendall(f"POST /api/v1/eth2/sign/{key} HTTP/1.1\r\nHost: signer\r\nAccept: application/json\r\n"
                        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        time.sleep(0.3)
        leaving.close()
        time.sleep(0.3)
        emu.choose("Approve")
        exiting.join(60)
        status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", vote, "application/json")
        check("order: a vote whose client left while it waited is not signed: asked again, it is signed",
              status == 200 and valid(text, vote_root(epoch + 2)), f"{status} {text[:80]}")
        status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", vote, "application/json")
        check("order: control, the same vote once more is refused by the device's record", status == 412,
              f"{status} {text[:80]}")
        with open(f"{WORK}/order.log") as log:
            said = log.read()
        check("order: the daemon says which request it left out", "ATTESTATION for 0x" in said
              and "not signed, its client left" in said, said[-200:])
    finally:
        daemon.terminate()
        daemon.wait(20)
        emu.stop()


def test_randao_ahead():
    """A RANDAO reveal depends only on the key and the epoch, and the device keeps no record of it.
    Left idle after a vote, the daemon signs the reveals of the vote's epoch and of the next one,
    and keeps them: a proposal in either epoch then takes one signature on the device, the block's.
    Shown by stopping the emulator after the vote: those two reveals are still answered, and the
    next epoch's is not. With --randao-ahead no, nothing is signed ahead."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the RANDAO reveals signed ahead: DAEMON is not set")
        return
    url = "http://127.0.0.1:9100"
    fulu = bytes.fromhex("06000000")
    info = {"fork": {"previous_version": "0x05000000", "current_version": "0x" + fulu.hex(), "epoch": "411392"},
            "genesis_validators_root": "0x" + MAINNET.hex()}
    epoch = 420000
    vote = {"type": "ATTESTATION", "fork_info": info, "attestation": {
        "slot": str(32 * epoch + 3), "index": "0", "beacon_block_root": "0x" + "22" * 32,
        "source": {"epoch": str(epoch - 1), "root": "0x" + "33" * 32},
        "target": {"epoch": str(epoch), "root": "0x" + "44" * 32}}}

    def reveal(e, timed=None):
        """The reveal of epoch `e`: answered and valid, and what came back. The time the answer took
        goes to `timed`, without the check of the signature, which takes py_ecc half a second."""
        request = {"type": "RANDAO_REVEAL", "fork_info": info, "randao_reveal": {"epoch": str(e)}}
        began = time.monotonic()
        status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", request, "application/json")
        if timed is not None:
            timed.append(time.monotonic() - began)
        root = sha(pad(le(e)), domain(b"\2\0\0\0", fulu, MAINNET))
        try:
            ok = status == 200 and bls.Verify(unhex(key), root, unhex(json.loads(text)["signature"]))
        except (ValueError, KeyError):
            ok = False
        return ok, f"{status} {text[:80]}"

    for ahead in ("yes", "no"):
        emu = Emulator()
        assert emu.enable(MAINNET)[0] == 0x9000
        emu.sock.close()  # the daemon takes the device from here
        log_name = f"ahead-{ahead}.log"
        arguments = ["--device", "127.0.0.1:9999", "--listen", "127.0.0.1:9100", "--keys", "1", "--randao-ahead", ahead]
        daemon = start_daemon(exe, arguments, url, log_name)
        try:
            key = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])[0]
            status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", vote, "application/json")
            assert status == 200, f"{status} {text[:80]}"
            # Each reveal waits for the device to be idle 1.5 s.
            until, said = time.monotonic() + (30 if ahead == "yes" else 6), ""
            while time.monotonic() < until and said.count(" ahead, ") < 2:
                time.sleep(0.25)
                with open(f"{WORK}/{log_name}") as log:
                    said = log.read()
            if ahead == "yes":
                # The device busy, an exit waiting for a press on its screen: a reveal signed ahead
                # goes back at once all the same, without waiting for the device.
                exit_request = {"type": "VOLUNTARY_EXIT", "fork_info": info,
                                "voluntary_exit": {"epoch": str(epoch), "validator_index": "123456"}}
                exited = []
                pressing = threading.Thread(target=lambda: exited.append(
                    http("POST", f"{url}/api/v1/eth2/sign/{key}", exit_request, "application/json")[0]))
                pressing.start()
                time.sleep(0.5)  # the exit is on the screen
                got, timed = [], []
                asking = threading.Thread(target=lambda: got.append(reveal(epoch, timed)))
                asking.start()
                asking.join(2)
                while_busy = bool(timed)  # answered before the press
                emu.choose("Approve")
                pressing.join(60)
                asking.join(60)
                ok, detail = got[0] if got else (False, "no answer")
                took = timed[0] if timed else 0
                check("ahead: while the device waits for a press, a reveal signed ahead is answered at once",
                      while_busy and ok and took < 0.5 and exited == [200],
                      f"{detail}, in {took * 1000:.0f} ms, before the press: {while_busy}, exit {exited}")
            emu.stop()
            lines = [line for line in said.splitlines() if " ahead, " in line]
            if ahead == "yes":
                check("ahead: left idle after a vote, the daemon signs the reveals of its epoch and the next",
                      len(lines) == 2 and all("signed in" in line for line in lines)
                      and f"epoch {epoch} " in lines[0] and f"epoch {epoch + 1} " in lines[1], str(lines))
                check("ahead: the device gone, the reveal of the vote's epoch is still answered", *reveal(epoch))
                check("ahead: and so is the next epoch's", *reveal(epoch + 1))
                ok, detail = reveal(epoch + 2)
                check("ahead: control, the epoch after is not: it needs the device", not ok, detail)
            else:
                check("ahead: with --randao-ahead no, nothing is signed ahead", lines == [], str(lines))
                ok, detail = reveal(epoch + 1)
                check("ahead: and with the device gone, the next epoch's reveal is not answered", not ok, detail)
        finally:
            daemon.terminate()
            daemon.wait(20)
            emu.stop()


def test_sync_proof_order():
    """Lodestar's client asks for a slot's sync committee selection proof as the slot begins, and
    sends the slot's message only once it has it. The daemon serves a proof for the slot under way,
    the latest slot a vote named or the next, before the selection proofs asked ahead, even those
    that came first. Here the requests wait behind an exit on the screen."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the order of the sync committee selection proofs: DAEMON is not set")
        return
    url, port = "http://127.0.0.1:9100", 9100
    arguments = ["--device", "127.0.0.1:9999", "--listen", f"127.0.0.1:{port}", "--keys", "1", "--randao-ahead", "no"]
    fulu = bytes.fromhex("06000000")
    info = {"fork": {"previous_version": "0x05000000", "current_version": "0x" + fulu.hex(), "epoch": "411392"},
            "genesis_validators_root": "0x" + MAINNET.hex()}
    epoch = 420000
    slot = 32 * epoch + 4
    vote = {"type": "ATTESTATION", "fork_info": info, "attestation": {
        "slot": str(slot), "index": "0", "beacon_block_root": "0x" + "22" * 32,
        "source": {"epoch": str(epoch - 1), "root": "0x" + "33" * 32},
        "target": {"epoch": str(epoch), "root": "0x" + "44" * 32}}}
    exit_request = {"type": "VOLUNTARY_EXIT", "fork_info": info,
                    "voluntary_exit": {"epoch": str(epoch), "validator_index": "123456"}}

    def proof(at):
        return {"type": "SYNC_COMMITTEE_SELECTION_PROOF", "fork_info": info,
                "sync_aggregator_selection_data": {"slot": str(at), "subcommittee_index": "1"}}

    def proof_root(at):
        return sha(sha(pad(le(at)), pad(le(1))), domain(b"\x08\0\0\0", fulu, MAINNET))

    def asked(body, answers, name):
        """Sends a request from a thread of its own; its answer goes to `answers` with the time it came."""
        def run():
            status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", body, "application/json")
            answers.append((time.monotonic(), name, status, text))
        thread = threading.Thread(target=run)
        thread.start()
        return thread

    def valid(text, root):
        try:
            return bls.Verify(unhex(key), root, unhex(json.loads(text)["signature"]))
        except (ValueError, KeyError):
            return False

    emu = Emulator()
    assert emu.enable(MAINNET)[0] == 0x9000
    emu.sock.close()  # the daemon takes the device from here
    daemon = start_daemon(exe, arguments, url, "sync-proofs.log")
    try:
        key = json.loads(http("GET", url + "/api/v1/eth2/publicKeys")[1])[0]
        status, text = http("POST", f"{url}/api/v1/eth2/sign/{key}", vote, "application/json")
        assert status == 200, f"{status} {text[:80]}"
        answers = []
        threads = [asked(exit_request, answers, "exit")]
        time.sleep(0.5)  # the exit is on the screen
        # Lighthouse's client asks for the proofs of the next two epochs, and an aggregation slot
        # proof is asked an epoch ahead.
        threads.append(asked(proof(slot + 64), answers, "proof ahead"))
        time.sleep(0.3)
        aggregation = {"type": "AGGREGATION_SLOT", "fork_info": info, "aggregation_slot": {"slot": str(slot + 32)}}
        threads.append(asked(aggregation, answers, "aggregation slot"))
        time.sleep(0.3)
        threads.append(asked(proof(slot + 1), answers, "proof of the slot"))
        time.sleep(0.3)
        emu.choose("Approve")
        for thread in threads:
            thread.join(60)
        served = [(name, status) for _, name, status, _ in sorted(answers)]
        texts = {name: text for _, name, _, text in answers}
        check("sync proofs: after the press, the proof of the slot under way goes before the proofs asked ahead",
              served == [("exit", 200), ("proof of the slot", 200), ("proof ahead", 200), ("aggregation slot", 200)]
              and valid(texts["proof of the slot"], proof_root(slot + 1))
              and valid(texts["proof ahead"], proof_root(slot + 64)), str(served))
    finally:
        daemon.terminate()
        daemon.wait(20)
        emu.stop()


def start_daemon(exe, arguments, url, log_name):
    log = open(f"{WORK}/{log_name}", "w")
    daemon = subprocess.Popen([exe] + arguments, stdout=log, stderr=log)
    for _ in range(200):
        time.sleep(0.25)
        if daemon.poll() is not None:
            raise SystemExit(f"a daemon stopped, see {WORK}/{log_name}")
        try:
            if http("GET", url + "/upcheck")[0] == 200:
                return daemon
        except OSError:
            continue
    daemon.kill()
    raise SystemExit("a daemon did not start")


def test_combiner():
    """Three devices with one share each, a daemon in front of each, and one more daemon that
    asks the three and gives the validator client the key's signature."""
    exe = os.environ.get("DAEMON")
    if not exe:
        print("skip the combiner: DAEMON is not set")
        return
    doc = yaml.safe_load(open(f"{DATA}/remote-signing-api/signing/paths/sign.yaml"))
    examples = {name: e["value"] for name, e in doc["post"]["requestBody"]["content"]["application/json"]["examples"].items()}
    root = unhex(examples["ATTESTATION"]["fork_info"]["genesis_validators_root"])

    def split():
        secret, slope = (secrets.randbelow(curve_order - 1) + 1 for _ in range(2))
        return G1_to_pubkey(multiply(G1, secret)), {i: (secret + slope * i) % curve_order for i in (1, 2, 3)}

    group, shares = split()
    # A second key, of which the first device is given a share that is not one.
    spoiled, spoiled_shares = split()
    spoiled_shares[1] = secrets.randbelow(curve_order - 1) + 1
    key, spoiled_key = "0x" + group.hex(), "0x" + spoiled.hex()
    emus, daemons = [], []
    signers = [f"http://127.0.0.1:{9101 + n}" for n in range(3)]
    front = "http://127.0.0.1:9100"

    def signed(name, to=key, public=group):
        status, body = http("POST", f"{front}/api/v1/eth2/sign/{to}", examples[name], "application/json")
        ok = status == 200 and bls.Verify(public, unhex(examples[name]["signingRoot"]), unhex(json.loads(body)["signature"]))
        return ok, f"{status} {body[:80]}"

    def arguments(n):
        # The network of the examples has one fork version: for its exit, that is Capella's.
        return ["--device", f"127.0.0.1:{emus[n].apdu}", "--listen", f"127.0.0.1:{9101 + n}", "--keys", "0",
                "--capella-fork-version", examples["VOLUNTARY_EXIT"]["fork_info"]["fork"]["current_version"]]

    def stop(n):
        daemons[n].terminate()
        daemons[n].wait(20)

    def start(n):
        daemons[n] = start_daemon(exe, arguments(n), signers[n], f"signer-{n}.log")

    def vote_request(source, target, block=b"\x11" * 32):
        """An attestation with these epochs, in the form of the API, with its signing root."""
        request = json.loads(json.dumps(examples["ATTESTATION"]))
        data = request["attestation"]
        data["slot"], data["beacon_block_root"] = str(32 * target), "0x" + block.hex()
        data["source"]["epoch"], data["target"]["epoch"] = str(source), str(target)
        body = attestation(32 * target, 0, block, source, unhex(data["source"]["root"]),
                           target, unhex(data["target"]["root"]))
        version = version_of(request["fork_info"]["fork"], target)
        request["signingRoot"] = "0x" + sha(data_root(body), domain(b"\1\0\0\0", version, root)).hex()
        return request

    def vote_signed(request):
        status, body = http("POST", f"{front}/api/v1/eth2/sign/{key}", request, "application/json")
        ok = status == 200 and bls.Verify(group, unhex(request["signingRoot"]), unhex(json.loads(body)["signature"]))
        return ok, f"{status} {body[:80]}"

    def vote_refused(request):
        status, body = http("POST", f"{front}/api/v1/eth2/sign/{key}", request, "application/json")
        return status == 412, f"{status} {body[:80]}"

    try:
        for n in range(3):
            emu = Emulator(number=n)
            emus.append(emu)
            assert emu.enable(root)[0] == 0x9000
            emu.write(GET_IMPORT_KEY)
            emu.choose("Approve")
            device_pub = emu.answer()[0]
            for slot, (public, parts) in enumerate(((group, shares), (spoiled, spoiled_shares))):
                emu.write(IMPORT_SHARE, seal_share(device_pub, slot, n + 1, public, parts[n + 1]))
                emu.choose("Approve")
                assert emu.answer()[1] == 0x9000
            emu.sock.close()  # its daemon takes the device from here
            daemons.append(start_daemon(exe, arguments(n), signers[n], f"signer-{n}.log"))
        daemons.append(start_daemon(exe, ["--combine", ",".join(signers), "--listen", "127.0.0.1:9100"], front, "combiner.log"))

        check("combiner: a signer with shares offers no key of its own",
              json.loads(http("GET", signers[0] + "/api/v1/eth2/publicKeys")[1]) == [])
        held = json.loads(http("GET", signers[1] + "/api/v1/shares")[1])
        check("combiner: a signer lists its shares", held == [{"pubkey": key, "share": 2}, {"pubkey": spoiled_key, "share": 2}], str(held))
        offered = json.loads(http("GET", front + "/api/v1/eth2/publicKeys")[1])
        check("combiner: offers the keys that enough signers hold", sorted(offered) == sorted([key, spoiled_key]), str(offered))
        check("combiner: a signer alone gives a partial signature, not the key's",
              not bls.Verify(group, unhex(examples["AGGREGATION_SLOT"]["signingRoot"]), unhex(json.loads(
                  http("POST", f"{signers[0]}/partial/v1/eth2/sign/{key}", examples["AGGREGATION_SLOT"], "application/json")[1])["signature"])))

        check("combiner: an attestation is signed for the key", *signed("ATTESTATION"))
        status, body = http("POST", f"{front}/api/v1/eth2/sign/{key}", examples["ATTESTATION"])
        check("combiner: the same attestation again is 412", status == 412, f"{status} {body[:60]}")
        check("combiner: a RANDAO reveal is signed for the key", *signed("RANDAO_REVEAL"))
        check("combiner: an unknown key is 404",
              http("POST", f"{front}/api/v1/eth2/sign/0x{'ab' * 48}", examples["RANDAO_REVEAL"])[0] == 404)
        check("combiner: a wrong share is left out, the two others sign", *signed("RANDAO_REVEAL", spoiled_key, spoiled))

        # An exit waits for a press on each device.
        answer = []
        thread = threading.Thread(target=lambda: answer.append(signed("VOLUNTARY_EXIT")))
        thread.start()
        time.sleep(1.0)
        for emu in emus:
            emu.choose("Approve")
        thread.join(200)
        check("combiner: an exit is signed once approved on the devices", *(answer[0] if answer else (False, "no answer")))

        stop(2)
        check("combiner: with one signer down, two still sign", *signed("SYNC_COMMITTEE_MESSAGE"))

        # A takeover. Two devices sign a vote while the third is down. Then the third is back and
        # one of the two is gone: the new pair has one device in common with the old one, and that
        # device holds the vote in its own record. Nothing is handed over between devices.
        check("takeover: two devices sign a vote while the third is down", *vote_signed(vote_request(10, 20)))
        start(2)
        stop(0)
        check("takeover: the other pair is refused a vote that surrounds it", *vote_refused(vote_request(9, 21)))
        alone = http("POST", f"{signers[2]}/partial/v1/eth2/sign/{key}", vote_request(9, 22), "application/json")[0]
        check("takeover: the device that was down would sign such a vote, the common one refused", alone == 200, str(alone))
        start(0)
        stop(2)
        check("takeover: the first pair signs a later vote", *vote_signed(vote_request(30, 40)))
        start(2)
        stop(0)
        check("takeover: the other pair is refused a second vote for the same target",
              *vote_refused(vote_request(30, 40, block=b"\x22" * 32)))
        check("takeover: and it signs the vote after that", *vote_signed(vote_request(31, 41)))

        stop(1)
        status, body = http("POST", f"{front}/api/v1/eth2/sign/{key}", examples["SYNC_COMMITTEE_SELECTION_PROOF"], "application/json")
        check("combiner: with two signers down, nothing is signed", status == 500, f"{status} {body[:90]}")
    finally:
        for daemon in daemons:
            if daemon.poll() is None:
                daemon.terminate()
                daemon.wait(20)
        for emu in emus:
            emu.stop()


def test_release():
    """A release build has none of the test commands, it takes a share only the sealed way, and
    a derived key waits for a press."""
    emu = Emulator(started=False)
    root = secrets.token_bytes(32)
    check("the app answers", emu.send(ATTEST, vote(0, root, 0, 1))[1] == NOT_ENABLED)
    for name, ins, data in (("import", IMPORT, bytes(62)), ("reset", RESET, b""), ("share", SHARE, bytes(200)),
                            ("envelope of any builder", TEST_ENVELOPE, bytes(176)),
                            ("deposit of any key", TEST_DEPOSIT, bytes(128))):
        check(f"no {name} command", emu.send(ins, data)[1] == UNKNOWN_COMMAND)
    emu.write(GET_IMPORT_KEY)
    emu.choose("Approve")
    device_pub, sw = emu.answer()
    check("the key to seal a share to is given", sw == 0x9000 and len(device_pub) == 65)
    secret = secrets.randbelow(curve_order - 1) + 1
    group = G1_to_pubkey(multiply(G1, secret))
    sealed = seal_share(device_pub, 0, 1, group, secret)
    check("a sealed share that was changed is refused",
          emu.send(IMPORT_SHARE, sealed[:160] + bytes([sealed[160] ^ 1]) + sealed[161:])[1] == BAD_IMPORT)
    emu.write(IMPORT_SHARE, sealed)
    emu.choose("Approve")
    check("a sealed share is taken once approved", emu.answer()[1] == 0x9000
          and emu.send(PUBKEY, struct.pack(">I", SLOT))[0] == group + b"\1")
    assert emu.enable(root)[0] == 0x9000
    check("a derived key signs nothing before a press starts it", emu.send(ATTEST, vote(0, root, 0, 1))[1] == NOT_STARTED)
    emu.write(START, struct.pack(">I", 0))
    emu.choose("Approve")
    check("and it signs once started", emu.answer()[1] == 0x9000 and emu.send(ATTEST, vote(0, root, 0, 1))[1] == 0x9000)
    emu.stop()


def main():
    if "--release" in sys.argv:
        test_release()
        print(f"\n{'FAILED: ' + ', '.join(FAILED) if FAILED else 'ALL PASSED'}")
        return bool(FAILED)
    test_record()  # first: it starts from a device as it is installed
    test_record_files()
    emu = Emulator()
    test_enable(emu)
    test_swap_during_approval(emu)
    test_api_examples(emu)
    test_aggregates(emu)
    test_registration(emu)
    test_deposit(emu)
    test_unanswered(emu)
    test_gloas(emu)
    test_eip3076(emu)
    test_threshold(emu)
    test_keys(emu)
    emu.stop()
    test_restart()
    test_power_cut()
    test_import()
    test_replacement()
    test_before_approval()
    test_daemon()
    test_exit_version()
    test_aggregate_without_fork_name()
    test_serving_order()
    test_randao_ahead()
    test_sync_proof_order()
    test_combiner()
    print(f"\n{'FAILED: ' + ', '.join(FAILED) if FAILED else 'ALL PASSED'}")
    return bool(FAILED)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for left in Emulator.running:
            left.proc.kill()
