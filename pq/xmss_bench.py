"""XMSS Bench on the emulator or the device: leanXMSS signatures whose randomizer the host finds and whose
one-time key the device opens, each checked against the reference code (leanVM's lean_xmss, through
xmss-host), and timed.

    python xmss_bench.py tcp [PORT] [COUNT]   the emulator (Speculos), default 9999
    python xmss_bench.py usb [COUNT]          the device, over HID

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


def tool(*args):
    return subprocess.run([HOST, *map(str, args)], check=True, capture_output=True, text=True).stdout.split()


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
    assert sw == 0x9000 and len(out) == 47, f"record {sw:#06x}"
    return {"bound": out[0], "used": out[1], "e": int.from_bytes(out[2:6], "big"), "msg": out[6:42],
            "signed": out[42], "c": int.from_bytes(out[43:47], "big")}


def after_record(dev):
    r = record(dev)
    print(f"record: {'leaf ' + str(r['e']) + (' signed with c ' + str(r['c']) if r['signed'] else ' reserved') if r['used'] else 'no leaf yet'}",
          flush=True)
    return r["e"] + 1 if r["used"] else 1


def main():
    usb = sys.argv[1] == "usb"
    dev = Usb() if usb else Tcp(int(sys.argv[2]) if len(sys.argv) > 2 else 9999)
    count = int(sys.argv[2 if usb else 3]) if len(sys.argv) > (2 if usb else 3) else 10
    seed, pp, prf, root, pk = load(dev)
    base = after_record(dev)

    rows, failures = [], 0
    for k in range(count):
        e = base + 3 * k
        m = os.urandom(36)
        r0, sw, t_start = call(dev, 0x21, e.to_bytes(4, "big") + m)
        assert sw == 0x9000 and len(r0) == 18, hex(sw)
        t = time.perf_counter()
        c, search_us, admissible, _ = tool("search", pp, root, e, m.hex(), r0.hex(), "all" if k < 3 else "")
        t_search = time.perf_counter() - t
        _, sw, t_finish = call(dev, 0x22, int(c).to_bytes(4, "big"))
        assert sw == 0x9000, f"finish {sw:#06x}"
        part, t_get = b"", 0.0
        for chunk in range(6):
            out, sw, took = call(dev, 0x23, p1=chunk)
            assert sw == 0x9000, f"get {chunk}: {sw:#06x}"
            part += out
            t_get += took
        verdict, same = tool("check", seed.hex(), FIRST, LAST, e, m.hex(), part.hex())
        failures += verdict != "verifies" or same != "same"
        device = t_start + t_finish + t_get
        rows.append((device, t_start, t_finish, t_get, int(search_us) / 1e6, t_search))
        print(f"leaf {e:4}  c {int(c):7}  device {device * 1e3:7.1f} ms (start {t_start * 1e3:5.1f}, "
              f"finish {t_finish * 1e3:7.1f}, out {t_get * 1e3:5.1f})  host search {int(search_us) / 1e3:6.1f} ms"
              f"{f'  admissible c below 2^21: {admissible}' if int(admissible) >= 0 else ''}  "
              f"{verdict}, {'same as the reference signer' if same == 'same' else 'NOT the reference signer'}",
              flush=True)

    # What the device must refuse, and what it must give again.
    e = base + 3 * (count - 1)
    checks = []
    m = os.urandom(36)
    _, sw, _ = call(dev, 0x21, e.to_bytes(4, "big") + m)
    checks.append(("refuses another message at the last leaf signed (at the start, before R_0)", sw == 0x6986, sw))
    r0, sw, _ = call(dev, 0x21, (e - 1).to_bytes(4, "big") + m)
    checks.append(("refuses a leaf below the last leaf signed (at the start)", sw == 0x6986, sw))
    e2 = e + 1
    r0, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    checks.append(("starts a new leaf", sw == 0x9000, sw))
    _, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + os.urandom(36))
    checks.append(("refuses a second message at a leaf only started (no R_0 for it)", sw == 0x6986, sw))
    r0b, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    checks.append(("starts the same message again at that leaf, same R_0", sw == 0x9000 and r0b == r0, sw))
    c, _, _, second = map(int, tool("search", pp, root, e2, m.hex(), r0.hex()))
    _, sw, _ = call(dev, 0x22, (c + 1 if c + 1 != second else c + 2).to_bytes(4, "big"))
    checks.append(("refuses a c whose digest is not a codeword", sw == 0x6A80, sw))
    _, sw, _ = call(dev, 0x22, (1 << 21).to_bytes(4, "big"))
    checks.append(("refuses a c of 2^21", sw == 0x6A84, sw))
    _, sw, _ = call(dev, 0x22, c.to_bytes(4, "big"))
    first = b"".join(call(dev, 0x23, p1=k)[0] for k in range(6)) if sw == 0x9000 else b""
    verdict, _ = tool("check", seed.hex(), FIRST, LAST, e2, m.hex(), first.hex()) if first else ("none", "")
    checks.append(("signs at the least c", sw == 0x9000 and verdict == "verifies", sw))
    _, sw, _ = call(dev, 0x22, c.to_bytes(4, "big"))
    again = b"".join(call(dev, 0x23, p1=k)[0] for k in range(6)) if sw == 0x9000 else b""
    checks.append(("gives the same signature for the same c again (a lost answer)", sw == 0x9000 and again == first, sw))
    if second < 1 << 21:
        _, sw, _ = call(dev, 0x22, second.to_bytes(4, "big"))
        checks.append((f"refuses another admissible c ({second}) at a leaf signed", sw == 0x6986, sw))
    r0c, sw, _ = call(dev, 0x21, e2.to_bytes(4, "big") + m)
    _, sw2, _ = call(dev, 0x22, c.to_bytes(4, "big"))
    checks.append(("after a new start of the same message, the same c only", sw == 0x9000 and sw2 == 0x9000, sw2))
    other = os.urandom(32)
    opp, oprf, oroot, _ = tool("key", other.hex(), FIRST, LAST)
    _, sw, _ = call(dev, 0x20, other + bytes.fromhex(opp) + bytes.fromhex(oprf) + bytes.fromhex(oroot))
    checks.append(("refuses to load another key", sw == 0x6984, sw))
    for name, ok, sw in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {sw:#06x}", flush=True)

    # leanVRF: the secret of a slot, at the start, the middle and the end of its batch of 1024.
    vseed = os.urandom(32)
    _, sw, _ = call(dev, 0x24, vseed)
    assert sw == 0x9000, hex(sw)
    for i in (0, 511, 1023, 1024 + 700):
        secret, sw, took = call(dev, 0x25, i.to_bytes(4, "big"))
        verdict, same = tool("vrf", vseed.hex(), 0, 2047, i, secret.hex()) if sw == 0x9000 else ("none", "")
        print(f"VRF slot {i:5}: {took * 1e3:6.1f} ms  {verdict}, {'same as the reference' if same == 'same' else 'NOT the reference'}",
              flush=True)

    devs = [r[0] for r in rows]
    print(f"\n{len(rows)} signatures, {failures} not verified or not the reference's; device median "
          f"{statistics.median(devs) * 1e3:.1f} ms (min {min(devs) * 1e3:.1f}, max {max(devs) * 1e3:.1f}), "
          f"finish median {statistics.median(r[2] for r in rows) * 1e3:.1f} ms; host search median "
          f"{statistics.median(r[4] for r in rows) * 1e3:.1f} ms; first signature {devs[0] * 1e3:.1f} ms", flush=True)


if __name__ == "__main__":
    main()
