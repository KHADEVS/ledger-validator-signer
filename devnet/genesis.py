"""The genesis of the test network: reads the state Lodestar's development mode writes (Fulu, mainnet
preset), picks validators, and puts the signer's keys in their place.

    python3 genesis.py look FILE
    python3 genesis.py pick FILE COUNT [--sync]
    python3 genesis.py make FILE OUT GENESIS_TIME INDEX=PUBKEY_HEX [INDEX=PUBKEY_HEX ...]

`pick` prints three lines: COUNT validators, the ranges of all the others (the keys the node keeps),
and where the picked ones propose in the first two epochs. Without --sync it picks validators that
sit in no sync committee, first those that propose from slot 20 on; with --sync, validators that sit
on one seat of the current committee.

`make` replaces every copy of each validator's key, in the registry and in the sync committees,
computes the committees' aggregate keys again and sets the genesis time. genesis_validators_root is
left as written: the chain takes it from the state, and it is the root the device signs for. The
fixed part of the state is walked by hand; before anything is changed, the stored aggregate keys
are computed from the stored committees, which checks the offsets. Needs py_ecc.
"""
import struct
import sys

from py_ecc.bls import G2ProofOfPossession as bls

ROOTS = 8192 * 32
VALIDATORS_OFFSET_AT = 8 + 32 + 8 + 16 + 112 + ROOTS + ROOTS + 4 + 72 + 4 + 8
VALIDATOR = 121
SEATS = 512
CURRENT = 2687381                                           # current_sync_committee: 512 keys, then their aggregate
NEXT = CURRENT + SEATS * 48 + 48                            # next_sync_committee
LOOKAHEAD = NEXT + SEATS * 48 + 48 + 4 + 16 + 4 + 48 + 12   # proposer_lookahead: the proposers of 64 slots


def read(path):
    data = open(path, "rb").read()
    first, after = struct.unpack_from("<II", data, VALIDATORS_OFFSET_AT)
    if first >= after or (after - first) % VALIDATOR or after > len(data):
        raise SystemExit("this is not the layout the tool knows")
    keys = [data[first + i * VALIDATOR:first + i * VALIDATOR + 48] for i in range((after - first) // VALIDATOR)]
    for name, at in (("current", CURRENT), ("next", NEXT)):
        if aggregate(data, at) != data[at + SEATS * 48:at + SEATS * 48 + 48]:
            raise SystemExit(f"the {name} sync committee's aggregate key is not where the tool looks")
    return data, first, keys


def seats(data, at):
    return [bytes(data[at + i * 48:at + i * 48 + 48]) for i in range(SEATS)]


def aggregate(data, at):
    return bls._AggregatePKs(seats(data, at))


def main():
    data, first, keys = read(sys.argv[2])
    sitting = seats(data, CURRENT)
    place = {key: i for i, key in enumerate(keys)}
    in_committees = set(sitting) | set(seats(data, NEXT))
    proposers = struct.unpack_from("<64Q", data, LOOKAHEAD)
    if sys.argv[1] == "look":
        time, slot = struct.unpack_from("<Q", data, 0)[0], struct.unpack_from("<Q", data, 40)[0]
        print(f"genesis_time {time}, slot {slot}, {len(keys)} validators, {len(data)} bytes")
        print(f"genesis_validators_root 0x{data[8:40].hex()}")
        print(f"fork versions: previous 0x{data[48:52].hex()}, current 0x{data[52:56].hex()}")
        print(f"{len(set(place[k] for k in sitting))} validators sit in the current sync committee, "
              f"{len(keys) - len(set(place[k] for k in in_committees))} in neither committee")
        return
    if sys.argv[1] == "pick":
        count, sync = int(sys.argv[3]), "--sync" in sys.argv[4:]
        if sync:
            seated = [place[k] for k in sitting]
            free = [v for v in range(len(keys)) if seated.count(v) == 1]
        else:
            free = [i for i, key in enumerate(keys) if key not in in_committees and data.count(key) == 1]
        early = []
        for slot in range(20, 64):
            if proposers[slot] in free and proposers[slot] not in early and len(early) < count:
                early.append(proposers[slot])
        picked = sorted(early + [v for v in free if v not in early][:count - len(early)])
        if len(picked) < count:
            raise SystemExit(f"only {len(picked)} validators to pick from")
        ranges, at = [], 0
        for v in picked + [len(keys)]:
            if v > at:
                ranges.append(f"{at}..{v - 1}")
            at = v + 1
        print(" ".join(map(str, picked)))
        print(" ".join(ranges))
        print("; ".join(f"validator {v} proposes at {[s for s, p in enumerate(proposers) if p == v]}"
                        for v in picked if v in proposers) or "none of them proposes in the first 64 slots")
        return
    out, time = sys.argv[3], int(sys.argv[4])
    patched = bytearray(data)
    struct.pack_into("<Q", patched, 0, time)
    swapped = []
    for swap in sys.argv[5:]:
        index, new = swap.split("=")
        index, new = int(index), bytes.fromhex(new.removeprefix("0x"))
        if len(new) != 48 or data.count(new) or index >= len(keys):
            raise SystemExit(f"validator {index}: the key must be 48 bytes and new to the file")
        old = keys[index]
        patched = bytearray(bytes(patched).replace(old, new))
        mine = [i for i, key in enumerate(sitting) if key == old]
        swapped.append(new)
        print(f"validator {index}: 0x{old.hex()[:16]}… replaced by 0x{new.hex()[:16]}… in {data.count(old)} places; "
              f"sync committee seats {mine or 'none'}; proposes at slots {[s for s, v in enumerate(proposers) if v == index]}")
    for at in (CURRENT, NEXT):
        patched[at + SEATS * 48:at + SEATS * 48 + 48] = aggregate(patched, at)
    assert len(patched) == len(data) and patched[8:40] == data[8:40]
    for new in swapped:
        assert bytes(patched[first:first + len(keys) * VALIDATOR]).count(new) == 1
    open(out, "wb").write(patched)
    print(f"genesis_time {time}, genesis_validators_root 0x{data[8:40].hex()}, written to {out}")


if __name__ == "__main__":
    main()
