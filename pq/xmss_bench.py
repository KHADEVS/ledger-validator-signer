"""XMSS Bench on the emulator or the device: leanXMSS signatures whose randomizer the host finds and whose
one-time key the device opens, each checked against the reference code (leanVM's lean_xmss, through
xmss-host), and timed.

    python xmss_bench.py tcp [PORT] [COUNT]   the emulator (Speculos), default 9999
    python xmss_bench.py usb [COUNT]          the device, over HID

The run times one Keccak-f[1600] permutation in each of the app's two implementations, then signs COUNT
messages (default 10) in each of four ways: each implementation, with every chain or with the chains
whose digit is 3 left out (the host puts their ends back). Then the checks of what the device must refuse
and give again, and leanVRF.

A TEST key over leaves 0..1023 (a pruned key: its public key is not the specification's, the work of
one signature is the same). The seed goes to the device in the clear: never a key that matters.

The app binds itself to the first key loaded. XMSS_SEED_FILE names a file that keeps the test seed
between runs (made if missing); without it each run makes a new seed, which needs a fresh install.
The signatures start above the leaf the device's record holds.
"""
import os
import socket
import statistics
import struct
import subprocess
import sys
import time

HOST = os.environ.get("XMSS_HOST", os.path.join(os.path.dirname(os.path.abspath(__file__)), "host", "target", "release", "xmss-host"))
FIRST, LAST = 0, 1023
N, V, MSG_LEN = 20, 80, 40
COMPACT, ASSEMBLY = 0, 1


class Host:
    """xmss-host kept running (`serve`): one line per command, one line per answer."""

    def __init__(self):
        self.p = subprocess.Popen([HOST, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, *args):
        self.p.stdin.write(" ".join(map(str, args)) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise IOError("xmss-host stopped")
        return line.split()


_host = None


def tool(*args):
    global _host
    if _host is None:
        _host = Host()
    return _host(*args)


class Tcp:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port))

    def exchange(self, apdu):
        self.s.sendall(struct.pack(">I", len(apdu)) + apdu)
        size = struct.unpack(">I", self._read(4))[0]
        data = self._read(size + 2)
        return data[:-2], int.from_bytes(data[-2:], "big")

    def _read(self, n):
        out = b""
        while len(out) < n:
            chunk = self.s.recv(n - len(out))
            if not chunk:
                raise IOError("closed")
            out += chunk
        return out


class Usb:
    def __init__(self):
        from ledgerblue.comm import getDongle
        self.d = getDongle(False)

    def exchange(self, apdu):
        from ledgerblue.commException import CommException
        try:
            return bytes(self.d.exchange(apdu, timeout=60)), 0x9000
        except CommException as e:
            return b"", e.sw


def apdu(ins, data=b"", p1=0):
    return bytes([0xE0, ins, p1, 0, len(data)]) + data


def call(dev, ins, data=b"", p1=0):
    t = time.perf_counter()
    out, sw = dev.exchange(apdu(ins, data, p1))
    return out, sw, time.perf_counter() - t


def get_part(dev, length):
    """The device's part, `length` bytes, in chunks of 250: the part and the time."""
    part, took = b"", 0.0
    for chunk in range((length + 249) // 250):
        out, sw, t = call(dev, 0x23, p1=chunk)
        if sw != 0x9000:
            return b"", took
        part += out
        took += t
    return part, took


def test_seed():
    path = os.environ.get("XMSS_SEED_FILE")
    if path and os.path.exists(path):
        return bytes.fromhex(open(path).read().strip())
    seed = os.urandom(32)
    if path:
        with open(path, "w") as f:
            f.write(seed.hex() + "\n")
    return seed


def load(dev):
    """Loads the test key; returns it. The device refuses any key but the one it is bound to."""
    seed = test_seed()
    pp, prf, root, pk = tool("key", seed.hex(), FIRST, LAST)
    _, sw, _ = call(dev, 0x20, seed + bytes.fromhex(pp) + bytes.fromhex(prf) + bytes.fromhex(root))
    assert sw == 0x9000, f"load {sw:#06x}"
    print(f"test key loaded: public key {pk}, leaves {FIRST}..{LAST}", flush=True)
    return seed, pp, prf, root, pk


def record(dev):
    out, sw, _ = call(dev, 0x26)
    assert sw == 0x9000 and len(out) == 11 + MSG_LEN, f"record {sw:#06x}"
    return {"bound": out[0], "used": out[1], "e": int.from_bytes(out[2:6], "big"), "msg": out[6:6 + MSG_LEN],
            "signed": out[6 + MSG_LEN], "c": int.from_bytes(out[7 + MSG_LEN:11 + MSG_LEN], "big")}


def after_record(dev):
    r = record(dev)
    print(f"record: {'leaf ' + str(r['e']) + (' signed with c ' + str(r['c']) if r['signed'] else ' reserved') if r['used'] else 'no leaf yet'}",
          flush=True)
    return r["e"] + 1 if r["used"] else 1


def finish_and_check(dev, seed, pp, root, e, m, c, threes, skip):
    """FINISH at c, the part read and put back together, checked: (sw, whole part, verdict, same, finish
    time, read time, bytes read)."""
    _, sw, t_finish = call(dev, 0x22, c.to_bytes(4, "big"), p1=1 if skip else 0)
    if sw != 0x9000:
        return sw, b"", "none", "", t_finish, 0.0, 0
    length = N + N * (V - threes) if skip else N + N * V
    part, t_get = get_part(dev, length)
    whole = bytes.fromhex(tool("fill", seed.hex(), FIRST, LAST, e, m.hex(), part.hex())[0]) if skip else part
    verdict, same = tool("check", seed.hex(), FIRST, LAST, e, m.hex(), whole.hex())
    return sw, whole, verdict, same, t_finish, t_get, len(part)


def logged(log, line):
    if log:
        log.write(line + "\n")
        log.flush()
        os.fsync(log.fileno())


def sign(dev, seed, pp, root, e, m, skip=True, count_all=False, log=None):
    """One signature at leaf e: start, search, finish, read, then checked against the reference. With `log`,
    each start and each c the device took are written to it, and to the disk, as they happen."""
    t0 = time.perf_counter()
    r0, sw, t_start = call(dev, 0x21, e.to_bytes(4, "big") + m)
    if sw != 0x9000:
        return {"error": f"start {sw:#06x}"}
    logged(log, f"start {e} {m.hex()} {r0.hex()}")
    t = time.perf_counter()
    c, search_us, admissible, second, threes = map(int, tool("search", pp, root, e, m.hex(), r0.hex(), *(["all"] if count_all else [])))
    t_search = time.perf_counter() - t
    _, sw, t_finish = call(dev, 0x22, c.to_bytes(4, "big"), p1=1 if skip else 0)
    if sw != 0x9000:
        return {"error": f"finish {sw:#06x}"}
    logged(log, f"signed {e} {c}")
    length = N + N * (V - threes) if skip else N + N * V
    part, t_get = get_part(dev, length)
    total = time.perf_counter() - t0
    whole = bytes.fromhex(tool("fill", seed.hex(), FIRST, LAST, e, m.hex(), part.hex())[0]) if skip else part
    verdict, same = tool("check", seed.hex(), FIRST, LAST, e, m.hex(), whole.hex())
    return {"e": e, "c": c, "r0": r0, "second": second, "threes": threes, "admissible": admissible,
            "start": t_start, "finish": t_finish, "out": t_get, "device": t_start + t_finish + t_get,
            "search": search_us / 1e6, "search_call": t_search, "total": total, "bytes": len(part),
            "verdict": verdict, "same": same == "same"}


def describe(s):
    if "error" in s:
        return s["error"]
    return (f"{s['verdict']}, {'same as the reference signer' if s['same'] else 'NOT the reference signer'}")


def median_ms(rows, key):
    return statistics.median(r[key] for r in rows) * 1e3


def main():
    usb = sys.argv[1] == "usb"
    dev = Usb() if usb else Tcp(int(sys.argv[2]) if len(sys.argv) > 2 else 9999)
    count = int(sys.argv[2 if usb else 3]) if len(sys.argv) > (2 if usb else 3) else 10
    seed, pp, prf, root, pk = load(dev)
    e = after_record(dev)

    # One permutation in each implementation: n = 1,000 against n = 100, so that the exchange cancels out.
    states = {}
    for impl, name in ((COMPACT, "compact loop"), (ASSEMBLY, "XKCP assembly")):
        times = {}
        for n in (100, 1000):
            out, sw, took = call(dev, 0x27, n.to_bytes(4, "big"), p1=impl)
            assert sw == 0x9000, f"bench {sw:#06x}"
            times[n] = took
            states[(impl, n)] = out
        print(f"Keccak-f[1600], {name}: {(times[1000] - times[100]) / 900 * 1e6:7.1f} us a permutation", flush=True)
    same_states = all(states[(COMPACT, n)] == states[(ASSEMBLY, n)] for n in (100, 1000))
    print(f"{'ok  ' if same_states else 'FAIL'} both implementations reach the same state", flush=True)

    ways = [(COMPACT, False, "compact loop, every chain"), (COMPACT, True, "compact loop, the 3s left out"),
            (ASSEMBLY, False, "XKCP assembly, every chain"), (ASSEMBLY, True, "XKCP assembly, the 3s left out")]
    summaries, failures, total_signed = [], 0, 0
    for impl, skip, name in ways:
        _, sw, _ = call(dev, 0x28, p1=impl)
        assert sw == 0x9000, f"use {sw:#06x}"
        print(f"\n{name}:", flush=True)
        rows = []
        for k in range(count):
            m = os.urandom(MSG_LEN)
            s = sign(dev, seed, pp, root, e, m, skip=skip, count_all=k < 3 and impl == ASSEMBLY and skip)
            e += 1
            total_signed += 1
            if "error" in s or s["verdict"] != "verifies" or not s["same"]:
                failures += 1
            if "error" in s:
                print(f"leaf {e - 1:4}  {s['error']}", flush=True)
                continue
            rows.append(s)
            counted = f"  admissible c below 2^21: {s['admissible']}" if s["admissible"] >= 0 else ""
            print(f"leaf {s['e']:4}  c {s['c']:7}  device {s['device'] * 1e3:6.1f} ms (start {s['start'] * 1e3:4.1f}, "
                  f"finish {s['finish'] * 1e3:6.1f}, out {s['out'] * 1e3:5.1f}, {s['bytes']:4} bytes)  "
                  f"host search {s['search'] * 1e3:5.1f} ms  start to end {s['total'] * 1e3:6.1f} ms{counted}  "
                  f"{describe(s)}", flush=True)
        if rows:
            devs = [r["device"] for r in rows]
            summaries.append(
                f"{name}: device median {median_ms(rows, 'device'):.1f} ms (min {min(devs) * 1e3:.1f}, max {max(devs) * 1e3:.1f}), "
                f"start {median_ms(rows, 'start'):.1f}, finish {median_ms(rows, 'finish'):.1f}, out {median_ms(rows, 'out'):.1f} ms "
                f"({statistics.median(r['bytes'] for r in rows):.0f} bytes); host search median {median_ms(rows, 'search'):.1f} ms, "
                f"max {max(r['search'] for r in rows) * 1e3:.1f}; start to end median {median_ms(rows, 'total'):.1f} ms")

    # What the device must refuse, and what it must give again: with the assembly, the 3s left out.
    _, sw, _ = call(dev, 0x28, p1=ASSEMBLY)
    last = e - 1
    checks = []
    m = os.urandom(MSG_LEN)
    _, sw, _ = call(dev, 0x21, last.to_bytes(4, "big") + m)
    checks.append(("refuses another message at the last leaf signed (at the start, before R_0)", sw == 0x6986, sw))
    _, sw, _ = call(dev, 0x21, (last - 1).to_bytes(4, "big") + m)
    checks.append(("refuses a leaf below the last leaf signed (at the start)", sw == 0x6986, sw))
    e2 = last + 1
    r0, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    checks.append(("starts a new leaf", sw == 0x9000, sw))
    _, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + os.urandom(MSG_LEN))
    checks.append(("refuses a second message at a leaf only started (no R_0 for it)", sw == 0x6986, sw))
    r0b, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    checks.append(("starts the same message again at that leaf, same R_0", sw == 0x9000 and r0b == r0, sw))
    c, _, _, second, threes = map(int, tool("search", pp, root, e2, m.hex(), r0.hex()))
    _, sw, _ = call(dev, 0x22, (c + 1 if c + 1 != second else c + 2).to_bytes(4, "big"), p1=1)
    checks.append(("refuses a c whose digest is not a codeword", sw == 0x6A80, sw))
    _, sw, _ = call(dev, 0x22, (1 << 21).to_bytes(4, "big"), p1=1)
    checks.append(("refuses a c of 2^21", sw == 0x6A84, sw))
    _, sw, _ = call(dev, 0x22, c.to_bytes(4, "big"), p1=2)
    checks.append(("refuses a FINISH that is neither every chain nor the 3s left out", sw == 0x6B00, sw))
    sw, first, verdict, same, _, _, _ = finish_and_check(dev, seed, pp, root, e2, m, c, threes, skip=True)
    checks.append(("signs at the least c, the 3s left out", sw == 0x9000 and verdict == "verifies" and same == "same", sw))
    sw, again, _, _, _, _, _ = finish_and_check(dev, seed, pp, root, e2, m, c, threes, skip=True)
    checks.append(("gives the same signature for the same c again (a lost answer)", sw == 0x9000 and again == first, sw))
    sw, whole, _, _, _, _, _ = finish_and_check(dev, seed, pp, root, e2, m, c, threes, skip=False)
    checks.append(("with every chain, gives the chain ends the host put back", sw == 0x9000 and whole == first, sw))
    if second < 1 << 21:
        _, sw, _ = call(dev, 0x22, second.to_bytes(4, "big"), p1=1)
        checks.append((f"refuses another admissible c ({second}) at a leaf signed", sw == 0x6986, sw))
    _, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    _, sw2, _ = call(dev, 0x22, c.to_bytes(4, "big"), p1=1)
    checks.append(("after a new start of the same message, the same c only", sw == 0x9000 and sw2 == 0x9000, sw2))
    key = seed + bytes.fromhex(pp) + bytes.fromhex(prf) + bytes.fromhex(root)
    _, sw, _ = call(dev, 0x20, key[:32 + N] + os.urandom(32) + key[64 + N:])
    checks.append(("refuses the same public key with another SK.prf", sw == 0x6984, sw))
    _, sw, _ = call(dev, 0x20, os.urandom(32) + key[32:])
    checks.append(("refuses the same public key with another seed", sw == 0x6984, sw))
    other = os.urandom(32)
    opp, oprf, oroot, _ = tool("key", other.hex(), FIRST, LAST)
    _, sw, _ = call(dev, 0x20, other + bytes.fromhex(opp) + bytes.fromhex(oprf) + bytes.fromhex(oroot))
    checks.append(("refuses to load another key", sw == 0x6984, sw))
    _, sw, _ = call(dev, 0x20, key)
    checks.append(("loads its own key again", sw == 0x9000, sw))
    for name, ok, sw in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {sw:#06x}", flush=True)
    bad = failures + (not same_states) + sum(not ok for _, ok, _ in checks)

    # leanVRF: the secret of a slot, at the start, the middle and the end of its batch of 1024.
    vseed = os.urandom(32)
    _, sw, _ = call(dev, 0x24, vseed)
    assert sw == 0x9000, hex(sw)
    for i in (0, 511, 1023, 1024 + 700):
        secret, sw, took = call(dev, 0x25, i.to_bytes(4, "big"))
        verdict, same = tool("vrf", vseed.hex(), 0, 2047, i, secret.hex()) if sw == 0x9000 else ("none", "")
        print(f"VRF slot {i:5}: {took * 1e3:6.1f} ms  {verdict}, {'same as the reference' if same == 'same' else 'NOT the reference'}",
              flush=True)
        bad += verdict != "verifies" or same != "same"

    print(f"\n{total_signed} signatures, {failures} not verified or not the reference's", flush=True)
    for line in summaries:
        print(line, flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
