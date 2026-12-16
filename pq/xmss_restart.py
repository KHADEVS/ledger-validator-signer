"""Whether a restart or a power cut undoes XMSS Bench's leaf record, on a device bound to the test key of
XMSS_SEED_FILE (see xmss_bench.py). Signatures with the app's default Keccak, the 3s left out.

    python xmss_restart.py usb sign COUNT   signs above the record, one leaf after another, and writes each
                                            step to XMSS_LOG as it goes: pull the cable during it
    python xmss_restart.py usb check        after the device is back: what the record holds, what the device
                                            refuses and gives again at that leaf, then 10 more signatures
    (tcp [PORT] in place of usb: the emulator)
"""
import os
import statistics
import sys
import time

from xmss_bench import FIRST, LAST, MSG_LEN, Tcp, Usb, after_record, call, describe, finish_and_check, load, record, sign, tool

LOG = os.environ.get("XMSS_LOG", "xmss-sign-log.txt")


def main():
    usb = sys.argv[1] == "usb"
    dev = Usb() if usb else Tcp(int(sys.argv[2]))
    rest = sys.argv[2:] if usb else sys.argv[3:]
    if rest[0] == "sign":
        seed, pp, prf, root, pk = load(dev)
        e = after_record(dev)
        totals = []
        with open(LOG, "a") as log:
            for _ in range(int(rest[1])):
                if e > LAST:
                    break
                s = sign(dev, seed, pp, root, e, os.urandom(MSG_LEN), log=log)
                timing = f", {s['total'] * 1e3:.0f} ms start to end" if "total" in s else ""
                print(f"{time.strftime('%H:%M:%S')} leaf {e:4}: {describe(s)}{timing}", flush=True)
                if "total" in s:
                    totals.append(s["total"])
                e += 1
        if totals:
            print(f"{len(totals)} signed, start to end median {statistics.median(totals) * 1e3:.0f} ms", flush=True)
        return

    checks = []
    other = os.urandom(32)
    opp, oprf, oroot, _ = tool("key", other.hex(), FIRST, LAST)
    _, sw, _ = call(dev, 0x20, other + bytes.fromhex(opp) + bytes.fromhex(oprf) + bytes.fromhex(oroot))
    checks.append(("another key is still refused after the restart", sw == 0x6984, sw))
    seed, pp, prf, root, pk = load(dev)
    r = record(dev)
    print(f"record after the restart: leaf {r['e']}, {'signed with c ' + str(r['c']) if r['signed'] else 'reserved, not signed'}",
          flush=True)
    logged = {}
    if os.path.exists(LOG):
        for line in open(LOG):
            f = line.split()
            if f[0] == "start":
                logged[int(f[1])] = (f[2], f[3])
            elif f[0] == "signed":
                logged.setdefault(int(f[1]), ("", ""))
    print(f"the log's last start: leaf {max(logged) if logged else None}", flush=True)
    e, m = r["e"], r["msg"]
    _, sw, _ = call(dev, 0x21, e.to_bytes(4, "big") + os.urandom(MSG_LEN))
    checks.append((f"refuses another message at leaf {e}", sw == 0x6986, sw))
    _, sw, _ = call(dev, 0x21, (e - 1).to_bytes(4, "big") + m)
    checks.append((f"refuses leaf {e - 1}, below it", sw == 0x6986, sw))
    r0, sw, _ = call(dev, 0x21, e.to_bytes(4, "big") + m)
    if logged.get(e, ("", ""))[1]:
        same_r0 = logged[e][0] == m.hex() and logged[e][1] == r0.hex()
        checks.append((f"gives the same first randomizer for the same message at leaf {e} as before the cut",
                       sw == 0x9000 and same_r0, sw))
    else:
        checks.append((f"starts the same message again at leaf {e} (the cut came before the host had its first "
                       "randomizer: nothing to compare it with)", sw == 0x9000, sw))
    least, _, _, second, threes = map(int, tool("search", pp, root, e, m.hex(), r0.hex()))
    if r["signed"]:
        checks.append(("the c recorded before the cut is the least one, the one the host gave", r["c"] == least, 0x9000))
    sw, _, verdict, same, _, _, _ = finish_and_check(dev, seed, pp, root, e, m, least, threes, skip=True)
    checks.append((f"signs leaf {e} at that c" + (" again, the same signature" if r["signed"] else ", its first signature"),
                   sw == 0x9000 and verdict == "verifies" and same == "same", sw))
    if second < 1 << 21:
        _, sw, _ = call(dev, 0x22, second.to_bytes(4, "big"), p1=1)
        checks.append((f"refuses another admissible c ({second}) at leaf {e}", sw == 0x6986, sw))
    for name, ok, sw in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {sw:#06x}", flush=True)
    bad = sum(not ok for _, ok, _ in checks)
    for k in range(10):
        n = e + 1 + k
        if n > LAST:
            break
        s = sign(dev, seed, pp, root, n, os.urandom(MSG_LEN))
        timing = f", {s['total'] * 1e3:.0f} ms start to end" if "total" in s else ""
        print(f"leaf {n:4}: {describe(s)}{timing}", flush=True)
        bad += "error" in s or s["verdict"] != "verifies" or not s["same"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
