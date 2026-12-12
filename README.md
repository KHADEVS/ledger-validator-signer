# ledger-validator-signer

An Ethereum validator signer that runs inside the secure element of a Ledger Nano S Plus, with a small daemon that serves the standard remote-signing API in front of it.

**Prototype. It is not audited, and it must not be used with a real key.** Its tests run in Ledger's emulator; on a device it has signed for [a few minutes](#on-a-nano-s-plus) at a time, and then for six hours under [two validator clients](#two-validator-clients).

The goal: getting root on the host gives an attacker neither the validator key nor a slashable signature.

## What it does

- **It computes the signing root itself**, from the fields of the duty. There is no command that signs a root given by the host.
- **It keeps the slashing record inside** ([EIP-3076](https://eips.ethereum.org/EIPS/eip-3076), minimal strategy). The record is written to the device's flash before the signature is made. It has two copies, each on a flash page of its own, and a write goes over the older one: a write cut by a power loss can spoil the page it was on, and the latest copy is on another, so the record is the one before the write and nothing was signed. A key with no copy left to read signs no vote and no block, where it could be taken for a new key. The host cannot roll the record back. More in [THREAT-MODEL.md](THREAT-MODEL.md#a-write-cut-by-a-power-loss).
- **It picks the domain of every duty.** An aggregate, a sync committee message or a RANDAO reveal can't come out as a block or a vote.
- **Automatic signing has to be enabled on the device**, for one network that the screen names. A network it doesn't know is shown as its full `genesis_validators_root`.
- **An exit needs a press every time.** The screen shows the validator index and the epoch.
- **A builder registration is signed only for the fee recipient and gas limit approved on the device**, and the public key in it is the device's own, not one sent by the host.
- **A key can be held as shares, one per device.** A share is imported encrypted to a key made inside the device, which shows what it imports and asks. Two devices of three then sign for the key, and a small combiner gives the validator client the key's signature. Any two pairs of devices have one in common, and that one refuses the conflicting vote.
- **A derived key takes its record across an update.** A new version of the app, or an OS update, empties the app's memory. So on an install a derived key signs nothing until a press starts it, as new or from a floor, or until its record is imported. A floor is the last vote and the last block the key signed, for the day the export is lost. Exporting the record stops the key first, and the export carries a tag keyed from the seed: the app takes back only its own. The steps, and the case they don't cover, are in [THREAT-MODEL.md](THREAT-MODEL.md#updating-a-single-device).

Keys are derived on the device at `m/12381/3600/i/0/0` ([EIP-2334](https://eips.ethereum.org/EIPS/eip-2334)). The app can't derive anything else. A key is derived once and stays in the secure element's memory while the app runs: on the chip the derivation takes about a second per level of the path ([measured](#on-a-nano-s-plus)), too long to redo for every signature.

## Key shares

An operator who already has a validator key splits it in three on a machine they trust, and loads one share into each device:

1. The device makes a P-256 key at first use and gives its public half. Its screen shows a check of it, to compare with the one shown where the share is encrypted, so that a host in between can't put its own key in its place.
2. The share is sealed to that key (ECDH, HKDF-SHA256, AES-256-GCM). The slot, the share's number, the validator's public key and what the validator signed before are sent in clear, and authenticated with the share.
3. The screen shows the slot, the share's number, both ends of the validator's key and the point from which the device will sign. Nothing is stored without a press.

The record of the slot starts at that point, as in an EIP-3076 import: an existing validator can't be made to sign again what it signed elsewhere. Importing the same share again never lowers its record. A slot signs every duty a derived key signs.

To replace a device, the key is split again. The devices that stay take their new shares first, and the new one comes last, starting from the records the two others showed. The order matters: [THREAT-MODEL.md](THREAT-MODEL.md#replacing-a-device) says why.

What the design trusts, and where it does not hold yet, is in [THREAT-MODEL.md](THREAT-MODEL.md).

## Duties

Every request type of the [remote-signing API](https://github.com/ethereum/remote-signing-api) that has a published signing root, except deposits:

| Duty | On the device |
| --- | --- |
| Attestation | slashing record, then signs |
| Block (header, Bellatrix and later) | slashing record, then signs |
| Aggregation slot, RANDAO reveal | signs |
| Aggregate and proof, in its three forms (before Electra, since Electra, since Gloas) | the bit list arrives in parts and is hashed as it comes, so its size needs no memory |
| Sync committee message, selection proof, contribution and proof | signs |
| Voluntary exit | asks on the screen |
| Builder registration | only for the approved fee recipient and gas limit |

Not signed: deposits (signed once, when a key is created), full blocks from before Bellatrix, and the Gloas payload duties, whose examples have no published root yet.

## The daemon

`daemon/` is a small Rust program: `GET /upcheck`, `GET /api/v1/eth2/publicKeys` and `POST /api/v1/eth2/sign/{key}`. It holds no key and decides nothing. It turns the JSON of a request into the fields the device asks for. A slashable duty comes back as `412`, as the API says. A derived key that is not started, or that was stopped by an export, comes back as `500` with the reason, and so does a key whose record the device can't read.

An exit is signed with Capella's fork version: since Deneb the chain checks every exit under it, whatever the fork of the day ([EIP-7044](https://eips.ethereum.org/EIPS/eip-7044)). The daemon does not read that version from the request, where Lighthouse and Lodestar put Capella's and Prysm the fork of the day, leaving the rule to the signer. It knows it for Mainnet, Hoodi and Sepolia, and takes it from `--capella-fork-version` on any other network, where an exit is refused without it.

An aggregate comes in two shapes. Lodestar [names the fork](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/util/externalSignerClient.ts#L231-L239) beside it, and Lighthouse [names none](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/signing_method/src/web3signer.rs#L72), at any fork. The layout of an aggregate changed in Electra, so when no fork is named the daemon reads the layout from the aggregate itself: only Electra's has `committee_bits`. Nothing in the shape tells Gloas from Electra, so such an aggregate is hashed Electra's way.

For a key held as shares, each device's daemon gives a partial signature at `POST /partial/v1/eth2/sign/{key}` and lists its shares at `GET /api/v1/shares`. It does not offer such a key in `publicKeys`: a partial signature is of no use to a validator client. A daemon started with `--combine http://a:9000,http://b:9000,http://c:9000` holds no device. It serves the standard API, asks every signer at once, and answers with the key's signature once two of them have signed. When the request carries its signing root, a partial signature that is wrong is found and left out.

A daemon reaches its device over USB with `--device usb`, and the emulator over TCP. Over USB it opens a Nano S Plus and no other Ledger. Before each duty it asks the device's OS which app is open, so that a command of this app goes to nothing else, and a locked device or a closed app makes the request fail with the reason. A device that was unplugged is opened again when it is back, and has to give the public key the daemon first read from it.

The daemon stops waiting for an answer after three minutes, and an answer can come later than that: an exit waits for a press. Such an answer must not be taken for the next one. The device answers on the USB channel of [the last report it received](https://github.com/LedgerHQ/ledger-secure-sdk/blob/fea5cb38a682720d23b226dcb7781310f62ea85f/protocol/src/ledger_protocol.c#L174), so the daemon sends every command on a channel of its own and leaves out what comes back on another. And while the app owes an answer, Ledger's SDK [refuses every command](https://github.com/LedgerHQ/ledger-secure-sdk/blob/fea5cb38a682720d23b226dcb7781310f62ea85f/io_legacy/src/os_io_legacy.c#L489-L494), the question about the open app included: once that question is answered, nothing is owed. The daemon's tests play these cases against a device written from that code.

The daemons talk to one another over plain HTTP.

## What is tested

`tests/run.py` drives a test build in [Speculos](https://github.com/LedgerHQ/speculos):

| Test | Source |
| --- | --- |
| 22 examples, one per duty and fork: the signature verifies against the published signing root | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| The same examples as HTTP requests to the daemon, the device behind it | same |
| An exit through the daemon, on Mainnet, with the fork data as Prysm sends it and as Lighthouse and Lodestar send it: both signatures verify under Capella's version. On a network the daemon does not know, the exit is refused until that version is given | this repository |
| An aggregate that names no fork, as Lighthouse sends it: the Electra and Fulu examples, sent again without the fork's name, are signed for their published roots | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| Every accept and refuse of the 38 cases matches | [slashing-protection-interchange-tests](https://github.com/eth-clients/slashing-protection-interchange-tests) |
| Aggregates with 38 sizes of bit list, from empty to the 131,072 bits of the limit, in the three forms, against a root computed apart from the device | this repository |
| Exit: reject and approve, what the screen shows. Registration: another fee recipient, gas limit or network is refused | this repository |
| 2-of-3 threshold: the three pairs sign for the group key, one share does not | this repository |
| Import of a share: 16 ways to tamper with it are refused, the screen shows what is imported, the record starts where the import says and never goes back, three slots sign a vote, a block and a RANDAO reveal as 2 of 3. After a new split of the key, the holders keep their records and a share of the old split combines with nothing | this repository |
| Replacing a device of a 2-of-3 set, with four devices: once the two that stay have their new shares, the old device's share combines with neither. The new device starts from the records their screens showed, refuses every vote that could conflict with one of the old split, and signs the next one with either. The wrong order is run too, and gives a double vote | this repository |
| Three devices with one share each, a daemon in front of each and a combiner: the API's examples are signed for the key, an exit needs a press on the devices, a wrong share is left out, one device down changes nothing, two down and nothing is signed. A takeover too: two devices sign a vote while the third is down, then the third is back and one of the two is gone, and the new pair is refused the vote that surrounds it and a second vote for the same target | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| A key derived on the device, across an update. It signs no duty until a press starts it. The export stops it, also after a restart. An export changed in any of 7 places, made for another network or made under another recovery phrase is refused. Its own export starts the key again, on the same install and after an update, and what was signed before is still refused. An older export does not lower the record of the install that made it. After an update it is taken, and a vote is signed twice: there the import screen is the only guard. With the export lost, a key started as new signs its last vote again; started from a floor, it refuses that vote, one that surrounds it, an older one and the block, and a floor below the record of the install does not lower it | this repository |
| Keys used in turn each sign with their own key | this repository |
| The record and the shares survive a restart; double and surround votes are still refused | this repository |
| A write to flash cut by a power loss. The emulator can't cut one, so the test leaves in the saved flash what [Ledger's SDK](https://github.com/LedgerHQ/ledger-device-rust-sdk/blob/3524ed78047d717e9bfd5d93f1287d580281704b/ledger_device_sdk/src/nvm.rs#L139-L143) says a cut can leave: the page being written unreadable, here erased, filled with noise, or half written. The record is the one before the write, and the next vote is signed over the spoiled copy. With no copy left, a key signs no vote and no block, old or new, and comes back only through an import approved on the screen. The pages of the settings and of the key states are spoiled too: nothing is signed until a person enables the network or starts the key again, and the records are still there | this repository |
| The screen names the network, and the host can't swap it during the approval | this repository |
| Nothing is signed before a network is enabled | this repository |

`tests/faults.py` breaks the app on purpose, one fault at a time (40 of them), and checks that the suite notices each one.

Signatures are verified with [py_ecc](https://github.com/ethereum/py_ecc), apart from the emulator's own BLS code.

Gloas hashes an attestation another way ([EIP-7688](https://eips.ethereum.org/EIPS/eip-7688): progressive lists and containers). The Gloas aggregate example has the same content as the Fulu one and another root, and both are matched.

## On a Nano S Plus

`tests/device.py` runs a release build on a device over USB. It enables Hoodi and starts the key, a press each the first time, and then nothing is pressed: it signs 20 votes and a few of every other duty, times each command, asks again for what the record must refuse, and checks every signature against the public key the device gave. On a device it also needs Ledger's [ledgerblue](https://github.com/LedgerHQ/blue-loader-python) (`pip install ledgerblue`), the tool that loaded the app.

On 2026-12-11, on a Nano S Plus with OS 1.7.0, with the release build of commit `3cde4f5` (SDK API level 27): the 54 signatures verify. The device refused a second vote for the last target, a vote that surrounds the last one, an older vote, a second block at the last slot and a vote for another network.

| Command | Runs | Median | Fastest | Slowest |
| --- | --- | --- | --- | --- |
| public key, first request | 1 | 257 | 257 | 257 |
| public key, again | 1 | 254 | 254 | 254 |
| vote | 20 | 995 | 994 | 997 |
| block | 5 | 994 | 993 | 994 |
| RANDAO reveal | 5 | 981 | 981 | 981 |
| aggregation slot proof | 5 | 981 | 981 | 982 |
| sync committee message | 5 | 983 | 983 | 984 |
| sync selection proof | 5 | 985 | 983 | 985 |
| sync contribution and proof | 3 | 1,008 | 1,008 | 1,008 |
| aggregate and proof, one committee (512 bits) | 3 | 1,037 | 1,036 | 1,039 |
| aggregate and proof, the largest (131,072 bits) | 3 | 2,277 | 2,275 | 2,277 |

Times in milliseconds, as the host sees them.

The run was made three times over seven hours, with the device left plugged in, the app left open and the PIN lock turned off. The table is the last one, and no duty's median moved by more than 1 ms from one run to another. After the first, 200 RANDAO reveals asked one after another over 13 minutes took 979 to 983 ms each.

The next day the same run went through the daemon, a release build on Windows that held the device over USB: with `--daemon`, `tests/device.py` sends each duty as a request of the API. The 54 signatures verify, the slashable requests come back as `412`, and at the median each duty took 7 or 8 ms more than its command alone: 1,002 ms for a vote. Between two runs the device was unplugged and plugged back in, and it gave the record it had before: the same last vote, last block and count of writes.

Then the faults were played on the device, while a client asked the daemon for a RANDAO reveal every few seconds and the daemon was never restarted. With the app closed, a request failed within 5 ms with `no app is open on the device: open "ETH Validator"`. Once the app was open again the next request was signed, in 6.5 s, since the key is derived again. With the device unplugged the answers were `the USB link failed` and then `no Ledger Nano S Plus is plugged in`; plugged back in and the app opened, it signed again, the first time in 6.8 s. An exit was asked and nobody pressed: after its three minutes the daemon answered that request with `the device did not answer`, and every request that followed with `the device waits for a press on its screen, and signs nothing meanwhile`. After the press the next request was signed, in 1.25 s: the exit's late answer was not taken for it.

The first request for a key after the app is opened derives it, once for as long as the app stays open. That request took 5,770 ms, against the 257 ms of the table, where the key was already there: 5.5 s of derivation. A Ledger Flex, which has [the same secure element](https://developers.ledger.com/docs/device-app/explanation/ledger-os/hardware-architecture), had given about the same through Ledger's Ethereum app: 1.09 s for one level of EIP-2333 derivation, so 5.4 s for a validator key, and 0.27 s for the rest of the command. A signature is a hash to G2 and a multiplication in G2, and takes the chip a little under a second whatever the duty. A vote or a block writes its record to flash first, and that is in its time.

An Ethereum validator's regular duties are two signatures per epoch: two seconds of the chip in 6.4 minutes. A proposal is two more in a row, the RANDAO reveal and then the block: two seconds of signing before the block can leave. In the sync committee, for 256 epochs (about 27 hours), a key signs every slot: a message, and a proof for each subcommittee it sits in, plus a contribution when it is picked to aggregate. With one subcommittee, that is two seconds of the twelve in a slot, and three when it aggregates. Tezos's developers [found](https://research-development.nomadic-labs.com/seoul-is-live.html) BLS signing on Ledger devices too slow for their chain, where a key signs twice per block; their app derived the key [twice for every signature](https://github.com/trilitech/ledger-app-tezos-baking/blob/17bb4f87b12eb09193026991fa790c9662c23345/src/crypto.c#L157-L159).

The device signs one duty at a time and keeps up to 32 derived keys ready, so the votes of keys that fall in the same slot wait for one another, a second each. A vote is asked [a third of the way into the slot](https://github.com/ethereum/consensus-specs/blob/4285d8aeeb2da9b19fa0eb2c80240671601be2ba/specs/phase0/validator.md#attesting) at the latest, and the aggregators [send theirs at two thirds](https://github.com/ethereum/consensus-specs/blob/4285d8aeeb2da9b19fa0eb2c80240671601be2ba/specs/phase0/validator.md#broadcast-aggregate): three votes fit in those four seconds if their aggregation slot proofs were asked before the slot, and a fourth can miss the aggregate. A validator votes in one of the 32 slots of an epoch. If each key's slot is drawn evenly and independently of the others, a vote is the fourth of its slot or later once in 4,000 with 8 keys on the device, 3 times in 1,000 with 16, and 2 times in 100 with 32. That is arithmetic on the measured second, not a measurement: two keys have signed on the chip, and their votes fell in the same slot [twice](#two-validator-clients).

## Two validator clients

On 2026-12-12 the validator clients of Lodestar 2.0.0 and Lighthouse 8.3.3 did their duties through the daemon on that Nano S Plus, each for one key of the device, on a test network made for the run.

The network has 640 validators, the mainnet preset with its 12-second slots, and Fulu from genesis. One Lodestar beacon node ran it with its mock execution engine, and held the keys of the 638 other validators itself. The device's keys 1 and 2 took the place of two validators' keys in the genesis file, and each client was given the daemon as its remote signer: Lodestar with `--externalSigner.urls`, Lighthouse with a `web3signer` validator definition. Node and clients ran in WSL and the daemon on Windows, where the device was plugged in; a relay written for the run passed the requests from one to the other and logged each of them.

In the first 60 epochs, 6 h 24 of the chain:

| | Lodestar's client, key 1 | Lighthouse's client, key 2 |
| --- | --- | --- |
| Votes included in the next block | 60 of 60 | 60 of 60 |
| Aggregates the node took | 60 of 60 | 60 of 60 |
| Blocks proposed, and on the chain | 5 of 5 | 4 of 4 |

A committee of this network has 20 validators, few enough that every member aggregates: each key signed three times per epoch, the aggregation slot proof, the vote and the aggregate, and twice more for a block. No slot was left without a block, from the third epoch on each was finalized two epochs later, and both validators were paid their head, target and source rewards in every one. Neither client logged an error or a warning, and the node refused none of their votes, aggregates or blocks.

The device was asked for 379 signatures and gave them all:

| Request | Client | Count | Median | Fastest | Slowest |
| --- | --- | --- | --- | --- | --- |
| vote | Lodestar | 60 | 968 | 903 | 1,043 |
| vote | Lighthouse | 60 | 960 | 900 | 1,026 |
| aggregation slot proof | Lodestar | 61 | 951 | 891 | 1,008 |
| aggregation slot proof | Lighthouse | 60 | 951 | 888 | 1,012 |
| aggregate and proof | Lodestar | 60 | 1,006 | 939 | 1,080 |
| aggregate and proof | Lighthouse | 60 | 1,003 | 935 | 1,058 |
| block | Lodestar | 5 | 971 | 957 | 980 |
| block | Lighthouse | 4 | 964 | 929 | 998 |
| RANDAO reveal | Lodestar | 5 | 964 | 946 | 981 |
| RANDAO reveal | Lighthouse | 4 | 954 | 919 | 1,001 |

Times in milliseconds, as the relay saw them. Eight requests found the device busy and waited, 1,051 ms at most. Twice the two keys voted in the same slot, and the second vote waited a second for the first: all four were in the next block.

A proposal is two signatures in a row, the RANDAO reveal and then the block. Nine blocks were proposed: the clients asked for the reveal up to 1.6 s into the slot and had the signed block 1.92 to 3.49 s into it, before the third of the slot at which its committee votes.

### The rest, in the emulator

The same network ran with the app in the emulator and the two clients unchanged: first as a rehearsal, then for what the device was not asked that night. Nothing below ran on the chip.

The rehearsal found a fault. The beacon node refused the aggregates of Lighthouse's client as badly signed: the daemon took a request that names no fork for the layout from before Electra. It now reads the layout from the aggregate, and the node takes them.

**Sync committee.** With the two keys seated in the first sync committee, one seat each, both clients asked for a message and a selection proof at every slot, and for a contribution when their validator was picked to aggregate. Over the six epochs watched, every block from the second on held both seats in its sync aggregate, 191 blocks; no message is made for the genesis slot. The clients published 53 contributions and the node refused none. Lodestar's client asks for one selection proof per slot. Lighthouse's asks at its start for those of [the next two epochs](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/src/lib.rs#L507), 64 in a row for a validator with one seat, then one per slot.

**Exit.** An exit was asked through each client's own command, `lodestar validator voluntary-exit` with the signer's address and `lighthouse validator-manager exit` through its client's HTTP API, on a network set to allow an exit from epoch 2. Rejected on the screen, the daemon answers `rejected on the device`, the command fails and the node receives nothing. Approved, the validator is `active_exiting` one slot later. Lighthouse's client waits [12 seconds](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/initialized_validators/src/lib.rs#L45) for the signer unless the validator's definition sets `request_timeout_ms`, and Lodestar's [sets no limit](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/util/externalSignerClient.ts#L174). In one run nobody pressed in time: Lighthouse's command failed after its 12 seconds and the exit stayed on the screen for 3 minutes 40. The device signs nothing while it waits, for any key. That epoch one validator's vote was not included, the other's came three blocks late, and each missed 18 or 19 of its 32 sync committee messages.

**Builder registration.** Both clients were started with the builder flow (`--builder`, `--builder-proposals`) and the same fee recipient and gas limit, approved once on the screen. Each asked for a registration and the app signed it. The node had no builder and no relay received them, so each signature was checked here against the registration's root, computed from its fields: 309 of 309. Refused by the node, Lighthouse's client signed a new registration at every slot, and Lodestar's kept the one it had.

**Two clients on one key.** The mistake that gets a validator slashed: a second client, Lighthouse's, was started on the key that Lodestar's client was running. Each epoch the two asked for the validator's vote within a tenth of a second. The app signed the first and the daemon answered the second with `412`: five votes signed and five refused in five epochs. Both had asked for the same vote; the record keeps epochs and no root, and refuses a second signature for a target whatever it holds. At slot 17 the validator had a block to propose and the node built one for each client: two different blocks, with another state root and another body root. The first was signed and the second refused. The chain has one block at that slot, and the validator was not slashed.

**At the chip's pace.** The emulator answers in 65 ms where the chip takes about 970. A last run held every answer back by the difference, with both keys in the sync committee: the queue a single device would have. Over two epochs the votes were in the next block and the sync committee messages in their aggregates, but the two blocks came late. Each was asked for while a selection proof was being signed, and was back 4.2 s into its slot, after the third of the slot: its committee had voted for the parent, and the sync aggregate of the next block was empty. Both blocks stayed on this chain of one node. This is the emulator behind a delay, not a device.

The runs do not show everything. On the chip no sync committee duty, no exit and no registration went through a client. No relay took a registration. Teku, Prysm, Nimbus and Vouch were not run, and at Gloas an aggregate from Lighthouse would be hashed Electra's way.

## What is missing

- **Days of duties on a device.** The longest run is six hours, of two keys under two validator clients, and the flash wear is not measured. Only the duties in the tables above have run on the chip: not the registration, the shares, or the export and import of a record. An exit was asked there, and its signature was never checked.
- **A power cut on the chip.** The flash is laid out for what Ledger's SDK says of a write that is cut, and the tests apply that damage to the emulator's saved flash. No power was cut on a device during a write.
- **The automatic lock.** A locked Ledger answers no command, so its automatic PIN lock has to be turned off while it signs, as [Tezos bakers](https://github.com/trilitech/ledger-app-tezos-baking#readme) do. The device should be used for nothing else and kept where only the operator reaches it. The app does not lock the device when it is closed yet.
- **More clients, and more through them on the chip.** Lodestar's and Lighthouse's validator clients ran, against one Lodestar node. Teku, Prysm, Nimbus and Vouch did not. On the chip no sync committee duty, no exit and no registration went through a client, and no relay has taken a registration. At Gloas an aggregate from Lighthouse would be hashed Electra's way.
- **USB from Linux, and a locked device.** The daemon has held a device from Windows only. On Linux it is the same code over hidraw: it compiles and its tests pass, and it has not talked to a device. What the daemon answers when the device is locked is tested against a device written from Ledger's code, and not yet on the chip.
- The Gloas payload duties.
- EIP-3076 files for the keys derived on the device. The device exports a key's record and takes its own export back, which is what an update needs. Nothing yet writes that export as an EIP-3076 file or walks an operator through an update. A derived key that signed in another signer before, under the same recovery phrase, is started from a floor that the operator gives by hand: nothing here reads it from that signer's EIP-3076 file.
- Creating the shares between the devices (a DKG), so that the key never exists whole. Today it is split on a machine the operator trusts.
- The device can't check that a share belongs to the key it is imported for. A wrong one gives partial signatures that don't combine.
- One fee recipient for all keys, where an operator may want one per key. A way to disable automatic signing, and flash wear levelling.
- While the device waits for a press, it signs nothing else.
- A proposal waits for its two signatures, and for whatever the device is signing when they are asked. On the chip the signed block was back 1.92 to 3.49 s into its slot. In the emulator held to the chip's pace, behind the sync committee duties of two keys, it was back at 4.2 s, [too late](#the-rest-in-the-emulator). The RANDAO reveal depends only on the epoch, so the daemon could ask for it before the slot, and it could serve a proposal before the duties that can wait. It does neither: requests are served in the order they come.

An operator would install the app by hand. It is not in Ledger's catalogue, which requires an audit by one of Ledger's partners.

## Build and test

With [ledger-app-dev-tools](https://github.com/LedgerHQ/ledger-app-builder):

```sh
make BOLOS_SDK=$NANOSP_SDK TEST_BUILD=1
sh tests/fetch.sh
pip install -r tests/requirements.txt
cargo build --release --manifest-path daemon/Cargo.toml
DAEMON=daemon/target/release/validator-signer-daemon python3 tests/run.py
```

Without `TEST_BUILD=1` the test commands don't exist.

On a Nano S Plus, set up with a recovery phrase made for the test, plugged in and unlocked:

```sh
pip install ledgerblue
make BOLOS_SDK=$NANOSP_SDK clean
make BOLOS_SDK=$NANOSP_SDK load
python3 tests/device.py
```

The SDK has to be the one of the device's OS: branch `API_LEVEL_27` of [ledger-secure-sdk](https://github.com/LedgerHQ/ledger-secure-sdk) for OS 1.7.0. `make load` hands the release build to `ledgerblue.loadApp`, with the arguments the [run on a device](#on-a-nano-s-plus) used, and the device asks before it takes an app that Ledger did not sign. `tests/device.py` needs the app open on the device.

The same run through the daemon, which then holds the device:

```sh
daemon/target/release/validator-signer-daemon --device usb --listen 127.0.0.1:9000 --keys 1 &
python3 tests/device.py --daemon http://127.0.0.1:9000 --epoch 142812
```

The daemon does not give a key's record, so `--epoch` says where the votes start: after the key's last vote, whose epoch every run prints.

## Commands

`CLA` is `E0`, `P1` and `P2` are 0. Integers inside a duty are little endian, as in SSZ. A duty starts with a header: key index 4 (big endian), fork version 4, `genesis_validators_root` 32.

| INS | Command | Data |
| --- | --- | --- |
| `03` | version | |
| `04` | app name | |
| `06` | public key; for a slot (32 to 35), the validator's key and the share's number | key index, 4 bytes big endian |
| `20` | enable automatic signing (asked on the device) | genesis_validators_root 32 |
| `21` | attestation | header, AttestationData 128 |
| `22` | block | header, BeaconBlockHeader 112 |
| `23` | read a key's record, then one byte: for a derived key 0 not started, 1 signing, 2 stopped | key 4 |
| `27` | aggregation slot | header, slot 8 |
| `28` | RANDAO reveal | header, epoch 8 |
| `29` | sync committee message | header, beacon_block_root 32 |
| `2A` | sync committee selection proof | header, slot 8, subcommittee_index 8 |
| `2C` | start of an aggregate or a contribution | header, kind 1, aggregator_index 8, then the fixed fields |
| `2D` | bytes of `aggregation_bits`, in order | up to 255 |
| `2E` | end: signs | aggregate signature 96, selection_proof 96 |
| `30` | voluntary exit (asked on the device) | header, epoch 8, validator_index 8 |
| `31` | set the fee recipient and gas limit (asked on the device) | fee recipient 20, gas limit 8 |
| `32` | builder registration | header with the genesis fork version, fee recipient 20, gas limit 8, timestamp 8 |
| `33` | the key to encrypt a share to (its check is shown on the device) | |
| `34` | import a share (asked on the device) | slot 1, share number 1, validator key 48, source 8, target 8, block slot 8, flags 1 (1: has voted, 2: has proposed; a starting point without its flag is refused), sender key 65, nonce 12, sealed share 32, tag 16 |

| `35` | start a derived key, as new or from a floor (asked on the device) | key 4, then for a floor: flags 1 (1: has voted, 2: has proposed), source 8, target 8, block slot 8. A floor without a flag, or with a value its flag does not cover, is refused |
| `36` | export a derived key's record, and stop the key (asked on the device) | key 4. Answer: key 4, validator key 48, genesis_validators_root 32, flags 1 (1: has voted, 2: has proposed), source 8, target 8, block slot 8, tag 32 |
| `37` | import a record exported under the same recovery phrase, and start the key (asked on the device) | the answer of `36`, unchanged |

A key index from 32 to 35 names the slot of an imported share, and is used like any other key.

Errors: `B101` slashable, `B102` network not enabled, `B103` unknown key or empty slot, or a key already started, `B104` busy, `B105` a duty in parts that does not hold together, `B106` not the approved fee recipient or gas limit, `B107` a share that does not decrypt or that the device can't hold, or a record whose tag is not the device's, or a floor that does not hold together, `B108` a derived key not started on this install, `B109` a key stopped by the export of its record, `B10A` a key whose record can't be read (it signs no vote and no block).

## Licence

[Apache-2.0](LICENSE). Built on Ledger's [app-btec](https://github.com/LedgerHQ/app-btec), see [NOTICE](NOTICE).
