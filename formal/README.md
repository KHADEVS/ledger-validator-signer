# A model of the record

`Record.tla` writes in TLA+ what `src/handler/validator.c` does with the record and the state of a key derived on the device, and `check.sh` has the model checker TLC go through every state the model can reach within its bounds. What it covers, what it found and what it leaves out are in [THREAT-MODEL.md](../THREAT-MODEL.md#a-model-of-the-record).

```
sh formal/check.sh
```

It needs Java 11 or later. It fetches TLC 1.7.4 (`tla2tools.jar`) once and checks it against its SHA-256; `TLA2TOOLS=path/to/tla2tools.jar` uses a copy of your own.

| Config | Variant | Expected |
| --- | --- | --- |
| `Record.cfg` | the code | no error: no two slashable messages, a key that signs always above what it signed, the latest written copy always the one read |
| `fault-target_below.cfg` | a vote refused only below the recorded target | two slashable messages |
| `fault-no_source.cfg` | no check of the source against the record | two slashable messages |
| `fault-sign_first.cfg` | the signature before the record is written | two slashable messages |
| `fault-one_copy.cfg` | one copy of the record, written over | two slashable messages |
| `fault-first_copy.cfg` | the first valid copy read, not the latest | two slashable messages |
| `fault-unchecked_sign.cfg` | a duty signed on the key's state without the check of the page of states | two slashable messages |
| `fault-unchecked_states.cfg` | the key states without their checksum, as in commit `24883a8` | two slashable messages |
| `reach.cfg` | the code | a run where the key signs again after an update, with votes and a block behind it |

The planted faults show that the model sees what it is meant to see; `reach.cfg` shows that it is not safe by doing nothing. All these use votes up to epoch 2, blocks at slot 0, three writes per install and one update: `Record.cfg` then has 2,844,307 distinct states, and the whole check takes about five minutes on four cores. `Record-long.cfg` is `Record.cfg` with blocks at two slots, run by hand: it found no error in 12,201,310 distinct states, in 31 minutes on four cores.
