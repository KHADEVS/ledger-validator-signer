"""A timed run of the duties on a device: a real Nano S Plus over USB, or the emulator.

    python tests/device.py              the device plugged in, a release build of the app open
    python tests/device.py --emulator   the same run in Speculos (APP and SPECULOS as for run.py)
    python tests/device.py --daemon http://127.0.0.1:9000
                                        the same duties as requests to the daemon, which holds the device

On a device, use a recovery phrase made for the test: the run signs votes and blocks that no
chain holds, under Hoodi's name, with the key number --key.

The run enables Hoodi and starts the key if they are not yet, which takes a press each. Then
nothing is pressed: it signs --count votes and a few of every other duty, times each command,
asks again for what the record must refuse, and checks every signature against the public key
the device gave. Epochs and slots start above the key's record, so the run can be repeated.

A time is the whole command as the host sees it: USB both ways, the hashing and the write to
flash on the device, the signature. The first request for the public key after the app opens
also derives the key (EIP-2333), which the app does once.

Through the daemon a time is the whole HTTP request, and nothing is asked on the device: the
network has to be enabled and the key started before, by a run without --daemon. The daemon
does not give the key's record, so --epoch says where the votes start when the record is ahead
of the clock: every run prints the epoch of its last vote.
"""
import argparse
import json
import os
import statistics
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # run.py, also under python -I

import run
from run import (AGGREGATION_SLOT, ATTEST, BEGIN, BITS, BLOCK, CONTRIBUTION, ELECTRA, ENABLE, END, GLOAS, HOODI,
                 MARK, NOT_ENABLED, NOT_STARTED, PUBKEY, RANDAO, SLASHABLE, START, STOPPED, SYNC_MESSAGE,
                 SYNC_SELECTION, attestation, bls, header, le, merkle, pad, sha)

VERSION = bytes.fromhex("70000910")  # Hoodi since Fulu
HOODI_GENESIS = 1742213400
OTHER_NETWORK = bytes(31) + b"\1"


class Usb:
    """A Ledger over USB, with the same two calls as run.Emulator."""

    def __init__(self):
        from ledgerblue.comm import getDongle
        self.dongle = getDongle(debug=False)

    def send(self, ins, data=b""):
        from ledgerblue.commException import CommException
        try:
            return bytes(self.dongle.exchange(bytearray([0xE0, ins, 0, 0, len(data)]) + data)), 0x9000
        except CommException as refused:
            return bytes(refused.data or b""), refused.sw

    def approve(self, ins, data, screen):
        print(f"  on the device: \"{screen}\", scroll to Approve and press both buttons", flush=True)
        return self.send(ins, data)

    def stop(self):
        self.dongle.close()


class Emulated(run.Emulator):
    def approve(self, ins, data, screen):
        self.write(ins, data)
        self.choose("Approve")
        return self.answer()


class Daemon:
    """The daemon in front of the device, with the same call as a device. Each command of the app
    is turned back into the request of the remote-signing API that the daemon makes it from, so
    the run and what it checks stay the same. A duty sent in parts is one request, at its end."""

    def __init__(self, url, key):
        self.url = url.rstrip("/")
        status, body = run.http("GET", f"{self.url}/api/v1/eth2/publicKeys")
        keys = json.loads(body) if status == 200 else []
        if key >= len(keys):
            raise SystemExit(f"the daemon lists {len(keys)} keys: start it with --keys {key + 1}")
        self.public = bytes.fromhex(keys[key][2:])
        self.slot, self.start, self.bits, self.why = 0, b"", b"", ""

    def send(self, ins, data=b""):
        if ins == BEGIN:
            self.start, self.bits = data, b""
            return b"", 0x9000
        if ins == BITS:
            self.bits += data
            return b"", 0x9000

        def h(value):
            return "0x" + value.hex()

        def n(value):
            return str(int.from_bytes(value, "little"))

        def vote(d):
            return {"slot": n(d[:8]), "index": n(d[8:16]), "beacon_block_root": h(d[16:48]),
                    "source": {"epoch": n(d[48:56]), "root": h(d[56:88])},
                    "target": {"epoch": n(d[88:96]), "root": h(d[96:128])}}

        first = self.start if ins == END else data
        head, d = first[:40], first[40:]
        if ins == ATTEST:
            duty = {"type": "ATTESTATION", "attestation": vote(d)}
        elif ins == BLOCK:
            duty = {"type": "BLOCK_V2", "beacon_block": {"version": "FULU", "block_header": {
                "slot": n(d[:8]), "proposer_index": n(d[8:16]), "parent_root": h(d[16:48]),
                "state_root": h(d[48:80]), "body_root": h(d[80:112])}}}
        elif ins == RANDAO:
            duty = {"type": "RANDAO_REVEAL", "randao_reveal": {"epoch": n(d)}}
        elif ins == AGGREGATION_SLOT:
            self.slot = int.from_bytes(d, "little")
            duty = {"type": "AGGREGATION_SLOT", "aggregation_slot": {"slot": n(d)}}
        elif ins == SYNC_MESSAGE:  # the command has no slot; the API gives one, which chooses the fork
            duty = {"type": "SYNC_COMMITTEE_MESSAGE",
                    "sync_committee_message": {"beacon_block_root": h(d), "slot": str(self.slot)}}
        elif ins == SYNC_SELECTION:
            duty = {"type": "SYNC_COMMITTEE_SELECTION_PROOF",
                    "sync_aggregator_selection_data": {"slot": n(d[:8]), "subcommittee_index": n(d[8:16])}}
        elif ins == END and d[:1] == CONTRIBUTION:
            duty = {"type": "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF", "contribution_and_proof": {
                "aggregator_index": n(d[1:9]), "selection_proof": h(data[96:]), "contribution": {
                    "slot": n(d[9:17]), "beacon_block_root": h(d[17:49]), "subcommittee_index": n(d[49:57]),
                    "aggregation_bits": h(d[57:73]), "signature": h(data[:96])}}}
        elif ins == END:
            aggregate = {"aggregation_bits": h(self.bits), "data": vote(d[9:137]), "signature": h(data[:96])}
            if d[0]:
                aggregate["committee_bits"] = h(d[141:149])
            duty = {"type": "AGGREGATE_AND_PROOF_V2", "aggregate_and_proof": {
                "version": {ELECTRA: "ELECTRA", GLOAS: "GLOAS"}.get(d[0], "DENEB"),
                "data": {"aggregator_index": n(d[1:9]), "selection_proof": h(data[96:]), "aggregate": aggregate}}}
        else:
            return b"", 0x6D00  # not a duty: the daemon has no request for it
        version = h(head[4:8])
        duty["fork_info"] = {"fork": {"previous_version": version, "current_version": version, "epoch": "0"},
                             "genesis_validators_root": h(head[8:40])}
        status, body = run.http("POST", f"{self.url}/api/v1/eth2/sign/0x{self.public.hex()}", duty,
                                accept="application/json")
        if status == 200:
            return bytes.fromhex(json.loads(body)["signature"][2:]), 0x9000
        self.why = f"{status} {body}"
        if status == 412:
            return b"", SLASHABLE
        for words, sw in (("not enabled", NOT_ENABLED), ("not started", NOT_STARTED), ("is stopped", STOPPED)):
            if words in body:
                return b"", sw
        return b"", 0x6F00

    def approve(self, ins, data, screen):
        raise SystemExit(f"\"{screen}\" is asked on the device, and the daemon has no request for it: "
                         "run once without --daemon")

    def stop(self):
        pass


def root_of(kind, object_root):
    """The signing root of an object under one of the domains, for Hoodi."""
    return sha(object_root, run.domain(bytes([kind, 0, 0, 0]), VERSION, HOODI))


def main():
    parser = argparse.ArgumentParser(description="A timed run of the duties on a device.")
    parser.add_argument("--emulator", action="store_true", help="run in Speculos, not on a device over USB")
    parser.add_argument("--key", type=int, default=0, help="the number of the derived key (default 0)")
    parser.add_argument("--count", type=int, default=20, help="how many votes are signed (default 20)")
    parser.add_argument("--keep", action="store_true", help="with --emulator: start from the memory the last run left")
    parser.add_argument("--daemon", metavar="URL", help="send the duties to the daemon at this address")
    parser.add_argument("--epoch", type=int, default=0, help="with --daemon: the epoch of the first vote, if after the clock's")
    args = parser.parse_args()
    if args.daemon:
        device = Daemon(args.daemon, args.key)
    else:
        device = Emulated(fresh=not args.keep, started=False) if args.emulator else Usb()
    key, number = args.key, struct.pack(">I", args.key)
    head = header(key, VERSION, HOODI)
    times, signed, failed = {}, [], []

    def timed(name, ins, data):
        start = time.perf_counter()
        out, sw = device.send(ins, data)
        times.setdefault(name, []).append(time.perf_counter() - start)
        return out, sw

    def check(name, ok, detail=""):
        print(("ok   " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)
        if not ok:
            failed.append(name)

    def duty(name, ins, data, signing_root):
        out, sw = timed(name, ins, data)
        if sw != 0x9000:
            check(f"{name} is signed", False, hex(sw))
        signed.append((name, signing_root, out))
        return sw

    if args.daemon:
        version, public = None, device.public
        check("the daemon lists the key", len(public) == 48)
    else:
        version, sw = device.send(0x03)
        check("the app answers", sw == 0x9000 and len(version) == 3, hex(sw))
        public, sw = timed("public key, first request", PUBKEY, number)
        check("the public key is given", sw == 0x9000 and len(public) == 48, hex(sw))
        timed("public key, again", PUBKEY, number)

    # What the key needs before it signs: its network, and a press that starts it
    # (asked with a duty that leaves nothing in the record)
    sw = device.send(RANDAO, head + le(0))[1]
    if sw == NOT_ENABLED:
        check("Hoodi is enabled", device.approve(ENABLE, HOODI, "Enable auto signing, Network Hoodi")[1] == 0x9000)
        sw = device.send(RANDAO, head + le(0))[1]
    if sw == NOT_STARTED:
        check("the key is started", device.approve(START, number, f"Start key as new, Key {key}")[1] == 0x9000)
    elif sw == STOPPED:
        raise SystemExit("this key was stopped by the export of its record: import it back, or use another --key")

    now = (int(time.time()) - HOODI_GENESIS) // (12 * 32)
    if args.daemon:
        epoch = max(now, args.epoch)
        slot = epoch * 32
    else:
        record, sw = device.send(MARK, number)
        if sw != 0x9000 or len(record) != 33:
            raise SystemExit(f"the record of the key can't be read: {hex(sw)}")
        has_block, has_vote = record[4], record[5]
        block_slot, source, target = struct.unpack("<QQQ", record[8:32])
        epoch = max(now, target + 1 if has_vote else 0, source if has_vote else 0)
        slot = max(epoch * 32, block_slot + 1 if has_block else 0)
    print(f"the run starts at epoch {epoch} and slot {slot}", flush=True)

    # Votes: each one a new target, as a validator signs one per epoch
    token = run.secrets.token_bytes
    for i in range(args.count):
        body = attestation((epoch + i) * 32, 3, token(32), epoch + i - 1, token(32), epoch + i, token(32))
        sw = duty("vote", ATTEST, head + body, root_of(1, run.data_root(body)))
        if args.daemon and i == 0 and sw == SLASHABLE:
            raise SystemExit(f"the record of the key is past epoch {epoch}: give --epoch, an epoch after its last vote")
    last = epoch + args.count - 1
    for i in range(5):
        parts = [le(slot + i), le(77), token(32), token(32), token(32)]
        duty("block", BLOCK, head + b"".join(parts), root_of(0, merkle([pad(parts[0]), pad(parts[1])] + parts[2:], 8)))
        duty("RANDAO reveal", RANDAO, head + le(epoch + i), root_of(2, pad(le(epoch + i))))
        duty("aggregation slot proof", AGGREGATION_SLOT, head + le(slot + i), root_of(5, pad(le(slot + i))))
        block_root = token(32)
        duty("sync committee message", SYNC_MESSAGE, head + block_root, root_of(7, block_root))
        duty("sync selection proof", SYNC_SELECTION, head + le(slot + i) + le(2),
             root_of(8, sha(pad(le(slot + i)), pad(le(2)))))

    # The two duties sent in several commands: the time is the whole exchange
    sig, proof = token(96), token(96)
    for i in range(3):
        block_root, bits = token(32), token(16)
        start = time.perf_counter()
        sw = device.send(BEGIN, head + CONTRIBUTION + le(77) + le(slot + i) + block_root + le(2) + bits)[1]
        out, sw = device.send(END, sig + proof) if sw == 0x9000 else (b"", sw)
        times.setdefault("sync contribution and proof", []).append(time.perf_counter() - start)
        contribution = merkle([pad(le(slot + i)), block_root, pad(le(2)), pad(bits), run.signature_root(sig)], 8)
        message = merkle([pad(le(77)), contribution, run.signature_root(proof)], 4)
        check("a sync contribution is signed", sw == 0x9000, hex(sw))
        signed.append(("sync contribution and proof", root_of(9, message), out))
    body = attestation(slot, 3, token(32), epoch, token(32), epoch + 1, token(32))
    for name, size in (("aggregate and proof, one committee (512 bits)", 512),
                       ("aggregate and proof, the largest (131,072 bits)", 131072)):
        for _ in range(3):
            value = run.secrets.randbits(size) | (1 << size)  # the bit that ends the list
            parts = (ELECTRA, 77, body, value.to_bytes(size // 8 + 1, "little"), token(8), sig, proof)
            start = time.perf_counter()
            out, sw = run.send_aggregate(device, key, VERSION, HOODI, *parts)
            times.setdefault(name, []).append(time.perf_counter() - start)
            check("an aggregate is signed", sw == 0x9000, hex(sw))
            signed.append((name, run.aggregate_root(*parts, VERSION, HOODI), out))

    # What the record must refuse, with the key that just signed
    def vote(source, target):
        return device.send(ATTEST, head + attestation(target * 32, 3, token(32), source, token(32), target, token(32)))[1]

    check("the last target again is refused", vote(last - 1, last) == SLASHABLE)
    check("a vote that surrounds the last one is refused", vote(last - 2, last + 1) == SLASHABLE)
    check("an older vote is refused", vote(epoch - 1, epoch) == SLASHABLE)
    old = b"".join([le(slot + 4), le(77), token(32), token(32), token(32)])
    check("a second block at the last slot is refused", device.send(BLOCK, head + old)[1] == SLASHABLE)
    other = header(key, VERSION, OTHER_NETWORK) + attestation(0, 0, bytes(32), last, bytes(32), last + 1, bytes(32))
    check("a vote for another network is refused", device.send(ATTEST, other)[1] == NOT_ENABLED)
    check("the next vote is signed", vote(last, last + 1) == 0x9000)
    device.stop()

    print(f"checking {len(signed)} signatures against the key the device gave...", flush=True)
    wrong = [name for name, signing_root, sig in signed if len(sig) != 96 or not bls.Verify(public, signing_root, sig)]
    check(f"the {len(signed)} signatures verify", not wrong, str(sorted(set(wrong))) if wrong else "")

    through = f"through the daemon at {args.daemon}" if args.daemon else f"app {'.'.join(map(str, version))}"
    print(f"\n{through}, key {key}, public key 0x{public.hex()}")
    print(f"the last vote of the key now has the target epoch {last + 1}")
    print(f"\n| {'Command':<48} | Runs | Median | Fastest | Slowest |")
    print(f"|{'-' * 50}|------|--------|---------|---------|")
    for name, values in times.items():
        ms = [1000 * v for v in values]
        print(f"| {name:<48} | {len(ms):>4} | {statistics.median(ms):>6.0f} | {min(ms):>7.0f} | {max(ms):>7.0f} |")
    print("\nTimes in milliseconds, as the host sees them." + (" In the emulator, they say nothing about a device."
                                                             if args.emulator else ""))
    if args.daemon and device.why and failed:
        print(f"the daemon's last refusal: {device.why}")
    print(f"\n{'FAILED: ' + ', '.join(failed) if failed else 'ALL PASSED'}")
    return bool(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for left in run.Emulator.running:
            left.proc.kill()
