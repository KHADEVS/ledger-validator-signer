"""Follows the signer's validators on the test network through the beacon node's API. For each
finished epoch: in which block each of their votes was included, whether each block they had to
propose is on the chain, their sync committee messages if they sit in the committee, their rewards,
and what the chain finalized. Ends after HOURS, or when the node stops answering, with a summary.

    python3 watch.py LOG HOURS INDEX [INDEX ...]
"""
import json
import sys
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:9596"
SLOTS, SECONDS = 32, 12


def get(path, body=None):
    request = urllib.request.Request(API + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as refused:
        if refused.code == 404:
            return None
        raise OSError(f"{path}: {refused.code} {refused.read()[:200]!r}")


def bit(hex_text, at):
    raw = bytes.fromhex(hex_text.removeprefix("0x"))
    return at // 8 < len(raw) and raw[at // 8] >> (at % 8) & 1 == 1


class Watch:
    def __init__(self, log, validators):
        self.log, self.validators = open(log, "a", encoding="utf-8"), validators
        self.blocks = {}       # slot -> None (no block) or (proposer, [(vote's slot, committee_bits, aggregation_bits)])
        self.duties = {}       # epoch -> {validator: [slots]}
        self.committees = {}   # epoch -> the committees, read while the head state is near that epoch
        self.seats = {}        # epoch -> {validator: [its seats in the sync committee]}
        self.sync = {v: [0, 0] for v in validators}    # sync messages found in blocks, and looked for
        self.votes = {v: [] for v in validators}       # (epoch, slot, included at or None)
        self.proposals = {v: [] for v in validators}   # (slot, on chain)
        self.empty = 0

    def say(self, text):
        line = f"{time.strftime('%H:%M:%S')}  {text}"
        self.log.write(line + "\n")
        self.log.flush()
        print(line, flush=True)

    def block(self, slot):
        if slot not in self.blocks:
            found = get(f"/eth/v2/beacon/blocks/{slot}")
            if found is None:
                self.blocks[slot] = None
            else:
                message = found["data"]["message"]
                self.blocks[slot] = (int(message["proposer_index"]), [
                    (int(a["data"]["slot"]), a.get("committee_bits"), a["aggregation_bits"])
                    for a in message["body"]["attestations"]], message["body"]["sync_aggregate"]["sync_committee_bits"])
            for old in [s for s in self.blocks if s < slot - 6 * SLOTS]:
                del self.blocks[old]
        return self.blocks[slot]

    def proposers(self, epoch):
        if epoch not in self.duties:
            found = get(f"/eth/v1/validator/duties/proposer/{epoch}")
            mine = {v: [] for v in self.validators}
            for duty in found["data"]:
                if int(duty["validator_index"]) in mine:
                    mine[int(duty["validator_index"])].append(int(duty["slot"]))
            self.duties[epoch] = mine
        # The node gives an epoch's committees only from a state within one epoch of it. In an epoch's
        # first moments its head state is still in the epoch before, and the next epoch's committees
        # are refused: they are read at a later turn.
        for near in (epoch, epoch + 1):
            if near not in self.committees:
                try:
                    self.committees[near] = get(f"/eth/v1/beacon/states/head/committees?epoch={near}")["data"]
                except OSError:
                    if near == epoch:
                        raise
        if epoch not in self.seats:
            sitting = [int(v) for v in get(f"/eth/v1/beacon/states/head/sync_committees?epoch={epoch}")["data"]["validators"]]
            self.seats[epoch] = {v: [i for i, who in enumerate(sitting) if who == v] for v in self.validators}
        return self.duties[epoch]

    def included(self, committees, validator, head):
        """The slot of the validator's vote in the epoch, and the first block that holds it."""
        for committee in committees:
            members = [int(v) for v in committee["validators"]]
            if validator not in members:
                continue
            slot, index, place = int(committee["slot"]), int(committee["index"]), members.index(validator)
            sizes = {int(c["index"]): len(c["validators"]) for c in committees if int(c["slot"]) == slot}
            for at in range(slot + 1, min(slot + SLOTS, head) + 1):
                found = self.block(at)
                for vote_slot, committee_bits, bits in (found[1] if found else []):
                    if vote_slot != slot:
                        continue
                    if committee_bits is None:  # before Electra: one committee per attestation, not told here
                        continue
                    chosen = [c for c in sorted(sizes) if bit(committee_bits, c)]
                    if index in chosen and bit(bits, sum(sizes[c] for c in chosen if c < index) + place):
                        return slot, at
            return slot, None
        return None, None

    def epoch(self, epoch, head):
        committees = self.committees.pop(epoch, None)
        if committees is None:
            committees = get(f"/eth/v1/beacon/states/{(epoch + 1) * SLOTS - 1}/committees?epoch={epoch}")["data"]
        first = epoch * SLOTS
        empty = [s for s in range(max(first, 1), first + SLOTS) if self.block(s) is None]
        self.empty += len(empty)
        parts = []
        for validator in self.validators:
            slot, at = self.included(committees, validator, head)
            self.votes[validator].append((epoch, slot, at))
            text = f"validator {validator}: vote of slot {slot} " + (f"in the block of slot {at} (+{at - slot})"
                                                                    if at else "NOT INCLUDED")
            for due in self.duties.get(epoch, {}).get(validator, []):
                found = self.block(due)
                made = bool(found) and found[0] == validator
                self.proposals[validator].append((due, made))
                text += f", block of slot {due} " + ("on the chain" if made else "MISSING")
            # The sync message of a slot is in the aggregate of the next slot's block. Nobody signs
            # one at the genesis slot: the first block's aggregate is empty for the whole committee.
            mine = self.seats.get(epoch, {}).get(validator, [])
            if mine:
                carriers = [self.block(s + 1) for s in range(max(first, 1), first + SLOTS)]
                held = sum(bit(c[2], seat) for c in carriers if c for seat in mine)
                asked = sum(len(mine) for c in carriers if c)
                self.sync[validator][0] += held
                self.sync[validator][1] += asked
                text += f", sync messages in {held} of {asked} aggregates" + ("" if held == asked else " (SYNC MISSED)")
            parts.append(text)
        if epoch not in self.duties:
            parts.append("proposers of this epoch not read")
        checkpoints = get("/eth/v1/beacon/states/head/finality_checkpoints")["data"]
        rewards = ""
        try:
            found = get(f"/eth/v1/beacon/rewards/attestations/{epoch}", [str(v) for v in self.validators])
            rewards = "; rewards " + ", ".join(
                f"{r['validator_index']}: head {r['head']} target {r['target']} source {r['source']}"
                for r in found["data"]["total_rewards"])
        except (OSError, KeyError, TypeError) as fault:
            rewards = f"; rewards not read ({str(fault)[:80]})"
        self.say(f"epoch {epoch}: " + "; ".join(parts) + f"; empty slots {empty or 'none'}; finalized epoch "
                 f"{checkpoints['finalized']['epoch']}, justified {checkpoints['current_justified']['epoch']}" + rewards)

    def summary(self):
        for validator in self.validators:
            votes, proposals = self.votes[validator], self.proposals[validator]
            distances = {}
            for _, slot, at in votes:
                key = f"+{at - slot}" if at else "never"
                distances[key] = distances.get(key, 0) + 1
            self.say(f"SUMMARY validator {validator}: {sum(1 for v in votes if v[2])} of {len(votes)} votes included "
                     f"({dict(sorted(distances.items()))}), {sum(1 for p in proposals if p[1])} of {len(proposals)} "
                     f"blocks on the chain {[p[0] for p in proposals]}"
                     + (f", {self.sync[validator][0]} of {self.sync[validator][1]} sync messages in the blocks' aggregates"
                        if self.sync[validator][1] else ""))
        self.say(f"SUMMARY the chain had {self.empty} empty slots in the epochs watched")


def main():
    watch = Watch(sys.argv[1], [int(v) for v in sys.argv[3:]])
    until = time.time() + float(sys.argv[2]) * 3600
    for _ in range(120):
        try:
            genesis = int(get("/eth/v1/beacon/genesis")["data"]["genesis_time"])
            break
        except (OSError, TypeError):
            time.sleep(1)
    else:
        raise SystemExit("the beacon node does not answer")
    watch.say(f"genesis at {time.strftime('%H:%M:%S', time.localtime(genesis))}, watching validators {watch.validators}")
    done, away = -1, 0
    while time.time() < until and away < 10:
        now = (int(time.time()) - genesis) // SECONDS
        try:
            if now >= 0:
                watch.proposers(now // SLOTS)
                head = int(get("/eth/v1/beacon/headers/head")["data"]["header"]["message"]["slot"])
                # A vote can be included until the end of the next epoch.
                away = 0
                while now >= (done + 3) * SLOTS + 1:
                    done += 1
                    try:
                        watch.epoch(done, head)
                    except (OSError, KeyError, TypeError, ValueError) as fault:
                        watch.say(f"epoch {done}: NOT READ ({str(fault)[:200]})")
        except (OSError, KeyError, TypeError, ValueError) as fault:
            away += 1
            watch.say(f"the node did not answer as expected: {str(fault)[:200]}")
        time.sleep(SECONDS)
    watch.summary()


if __name__ == "__main__":
    main()
