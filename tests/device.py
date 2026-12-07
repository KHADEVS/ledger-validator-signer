"""A timed run of the duties on a device: a real Nano S Plus over USB, or the emulator.

    python tests/device.py              the device plugged in, a release build of the app open
    python tests/device.py --emulator   the same run in Speculos (APP and SPECULOS as for run.py)

On a device, use a recovery phrase made for the test: the run signs votes and blocks that no
chain holds, under Hoodi's name, with the key number --key.

The run enables Hoodi and starts the key if they are not yet, which takes a press each. Then
nothing is pressed: it signs --count votes and a few of every other duty, times each command,
asks again for what the record must refuse, and checks every signature against the public key
the device gave. Epochs and slots start above the key's record, so the run can be repeated.

A time is the whole command as the host sees it: USB both ways, the hashing and the write to
flash on the device, the signature. The first request for the public key after the app opens
also derives the key (EIP-2333), which the app does once.
"""
import argparse
import os
import statistics
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # run.py, also under python -I

import run
from run import (AGGREGATION_SLOT, ATTEST, BEGIN, BLOCK, CONTRIBUTION, ELECTRA, ENABLE, END, HOODI, MARK,
                 NOT_ENABLED, NOT_STARTED, PUBKEY, RANDAO, SLASHABLE, START, STOPPED, SYNC_MESSAGE,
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


def root_of(kind, object_root):
    """The signing root of an object under one of the domains, for Hoodi."""
    return sha(object_root, run.domain(bytes([kind, 0, 0, 0]), VERSION, HOODI))


def main():
    parser = argparse.ArgumentParser(description="A timed run of the duties on a device.")
    parser.add_argument("--emulator", action="store_true", help="run in Speculos, not on a device over USB")
    parser.add_argument("--key", type=int, default=0, help="the number of the derived key (default 0)")
    parser.add_argument("--count", type=int, default=20, help="how many votes are signed (default 20)")
    parser.add_argument("--keep", action="store_true", help="with --emulator: start from the memory the last run left")
    args = parser.parse_args()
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

    record, sw = device.send(MARK, number)
    if sw != 0x9000 or len(record) != 33:
        raise SystemExit(f"the record of the key can't be read: {hex(sw)}")
    has_block, has_vote = record[4], record[5]
    block_slot, source, target = struct.unpack("<QQQ", record[8:32])
    now = (int(time.time()) - HOODI_GENESIS) // (12 * 32)
    epoch = max(now, target + 1 if has_vote else 0, source if has_vote else 0)
    slot = max(epoch * 32, block_slot + 1 if has_block else 0)
    print(f"the run starts at epoch {epoch} and slot {slot}", flush=True)

    # Votes: each one a new target, as a validator signs one per epoch
    token = run.secrets.token_bytes
    for i in range(args.count):
        body = attestation((epoch + i) * 32, 3, token(32), epoch + i - 1, token(32), epoch + i, token(32))
        duty("vote", ATTEST, head + body, root_of(1, run.data_root(body)))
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

    print(f"\napp {'.'.join(map(str, version))}, key {key}, public key 0x{public.hex()}")
    print(f"\n| {'Command':<48} | Runs | Median | Fastest | Slowest |")
    print(f"|{'-' * 50}|------|--------|---------|---------|")
    for name, values in times.items():
        ms = [1000 * v for v in values]
        print(f"| {name:<48} | {len(ms):>4} | {statistics.median(ms):>6.0f} | {min(ms):>7.0f} | {max(ms):>7.0f} |")
    print("\nTimes in milliseconds, as the host sees them." + (" In the emulator, they say nothing about a device."
                                                             if args.emulator else ""))
    print(f"\n{'FAILED: ' + ', '.join(failed) if failed else 'ALL PASSED'}")
    return bool(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for left in run.Emulator.running:
            left.proc.kill()
