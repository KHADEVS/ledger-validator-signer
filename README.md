# ledger-validator-signer

An Ethereum validator signer that runs inside the secure element of a Ledger Nano S Plus, with a small daemon that serves the standard remote-signing API in front of it.

**Prototype. It is not audited, and it must not be used with a real key.** Its tests run in Ledger's emulator; on a device it has signed for [a few minutes](#on-a-nano-s-plus) at a time, and then for eleven hours and for twenty-five under [two validator clients](#two-validator-clients), and for two after a fork to [Gloas](#gloas), and since with the [sync committee](#gloas-with-the-sync-committee).

The goal: getting root on the host gives an attacker neither the validator key nor a slashable signature.

## What it does

- **It computes the signing root itself**, from the fields of the duty. There is no command that signs a root given by the host.
- **It keeps the slashing record inside** ([EIP-3076](https://eips.ethereum.org/EIPS/eip-3076), minimal strategy). The record is written to the device's flash before the signature is made. It has two copies, each on a flash page of its own, and a write goes over the older one: a write cut by a power loss can spoil the page it was on, and the latest copy is on another, so the record is the one before the write and nothing was signed. A key with no copy left to read signs no vote and no block, where it could be taken for a new key. The host cannot roll the record back. More in [THREAT-MODEL.md](THREAT-MODEL.md#a-write-cut-by-a-power-loss), and a [model of this logic](THREAT-MODEL.md#a-model-of-the-record) in TLA+ that TLC checks.
- **It picks the domain of every duty.** An aggregate, a sync committee message or a RANDAO reveal can't come out as a block or a vote.
- **Automatic signing has to be enabled on the device**, for one network that the screen names. A network it doesn't know is shown as its full `genesis_validators_root`.
- **An exit needs a press every time.** The screen shows the validator index and the epoch.
- **A builder registration, and since Gloas a proposer's preferences, are signed only for the fee recipient and gas limit approved on the device**, and the public key in a registration is the device's own, not one sent by the host. What a block pays is not checked: the device signs its header, over a body the host builds.
- **A key can be held as shares, one per device.** A share is imported encrypted to a key made inside the device, which shows what it imports and asks. Two devices of three then sign for the key, and a small combiner gives the validator client the key's signature. Any two pairs of devices have one in common, and that one refuses the conflicting vote.
- **A derived key takes its record across an update.** A new version of the app, or an OS update, empties the app's memory. So on an install a derived key signs nothing until a press starts it, as new or from a floor, or until its record is imported. A floor is the last vote and the last block the key signed, for the day the export is lost or for a key that signed in another signer before: the daemon reads it from an EIP-3076 file, and the device takes it only for the network it is enabled for. Exporting the record stops the key first, and the export carries a tag keyed from the seed: the app takes back only its own. The steps, and the case they don't cover, are in [THREAT-MODEL.md](THREAT-MODEL.md#updating-a-single-device).

Keys are derived on the device at `m/12381/3600/i/0/0` ([EIP-2334](https://eips.ethereum.org/EIPS/eip-2334)). The app can't derive anything else. A key is derived once and stays in the secure element's memory while the app runs: on the chip the derivation takes about a second per level of the path ([measured](#on-a-nano-s-plus)), too long to redo for every signature.

## Key shares

An operator who already has a validator key splits it in three on a machine they trust, and loads one share into each device:

1. The device makes a P-256 key at first use and gives its public half. Its screen shows a check of it, to compare with the one shown where the share is encrypted, so that a host in between can't put its own key in its place.
2. The share is sealed to that key (ECDH, HKDF-SHA256, AES-256-GCM). The slot, the share's number, the validator's public key and what the validator signed before are sent in clear, and authenticated with the share.
3. The screen shows the slot, the share's number, both ends of the validator's key and the point from which the device will sign. Nothing is stored without a press.

The record of the slot starts at that point, as in an EIP-3076 import: an existing validator can't be made to sign again what it signed elsewhere. Importing the same share again never lowers its record. A device holds one share of a key: it refuses another share of that key in another slot, since with two it would sign alone. A slot signs every duty a derived key signs.

To replace a device, the key is split again. The devices that stay take their new shares first, and the new one comes last, starting from the records the two others showed. The order matters: [THREAT-MODEL.md](THREAT-MODEL.md#replacing-a-device) says why.

What the design trusts, and where it does not hold yet, is in [THREAT-MODEL.md](THREAT-MODEL.md).

## Duties

The request types of the [remote-signing API](https://github.com/ethereum/remote-signing-api) that a validator signs, except the few below the table:

| Duty | On the device |
| --- | --- |
| Attestation | slashing record, then signs |
| Block (header, Bellatrix and later) | slashing record, then signs |
| Aggregation slot, RANDAO reveal | signs |
| Aggregate and proof, in its three forms (before Electra, since Electra, since Gloas) | the bit list arrives in parts and is hashed as it comes, so its size needs no memory |
| Sync committee message, selection proof, contribution and proof | signs |
| Voluntary exit | asks on the screen |
| Deposit | asks on the screen, which shows the amount, the withdrawal credentials in full and the network |
| Builder registration | only for the approved fee recipient and gas limit |
| Payload timeliness vote (Gloas) | signs |
| Execution payload envelope (Gloas) | only for a payload the validator built itself |
| Proposer preferences (Gloas) | only for the approved fee recipient and gas limit |

Not signed: full blocks from before Bellatrix, and two requests of Gloas. A builder's bid is a builder's to sign, and a validator that builds its own payload leaves its bid unsigned. The request authentication of the builder API (`BUILDER_REQUEST_AUTH`) signs data agreed with a builder out of band: without it a proposer can take a bid [broadcast on the network](https://github.com/ethereum/consensus-specs/blob/dbc6c68e3607c217009fcec8ef56db3461978ff7/specs/gloas/validator.md#signed-execution-payload-bid), not one asked of a builder over that API.

None of the slashing conditions covers the three Gloas duties, so the device keeps no record for them.

## The daemon

`daemon/` is a small Rust program: `GET /upcheck`, `GET /api/v1/eth2/publicKeys` and `POST /api/v1/eth2/sign/{key}`. It holds no key and decides nothing. It turns the JSON of a request into the fields the device asks for. A slashable duty comes back as `412`, as the API says. A duty asked on the screen comes back as `403` when the person at the device rejects it, and also when it is left a minute without an answer: the app then answers no by itself, so that a forgotten question does not hold back the duties behind it any longer. A derived key that is not started, or that was stopped by an export, comes back as `500` with the reason, and so does a key whose record the device can't read.

An exit is signed with Capella's fork version: since Deneb the chain checks every exit under it, whatever the fork of the day ([EIP-7044](https://eips.ethereum.org/EIPS/eip-7044)). The daemon does not read that version from the request, where Lighthouse and Lodestar put Capella's and Prysm the fork of the day, leaving the rule to the signer. It knows it for Mainnet, Hoodi and Sepolia, and takes it from `--capella-fork-version` on any other network, where an exit is refused without it.

A deposit puts the device's own key in the message and is asked on the screen every time: the first deposit for a key sets its withdrawal credentials, which decide who can withdraw its balance. The device refuses credentials that allow no withdrawal (a prefix above `0x02`) and an address not preceded by eleven zero bytes. A deposit names its network only by its genesis fork version. The device checks it against the network it is enabled for when that is Mainnet, Hoodi or Sepolia, and shows it otherwise; the daemon knows those three and takes another from `--genesis-fork-version` and `--genesis-validators-root`.

An aggregate comes in two shapes. Lodestar [names the fork](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/util/externalSignerClient.ts#L231-L239) beside it, and so does Vero. Nimbus's client names [the fork of the aggregate's type](https://github.com/status-im/nimbus-eth2/blob/51b25eb399f41c94937527c93669affba5664332/beacon_chain/spec/eth2_apis/rest_types.nim#L1086-L1092), in small letters: `electra` on a Fulu network, where the other two write `FULU`. The daemon reads the name either way and refuses one it does not know. Lighthouse [names none](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/signing_method/src/web3signer.rs#L72), at any fork. The layout of an aggregate changed in Electra, so when no fork is named the daemon reads the layout from the aggregate itself: only Electra's has `committee_bits`. Gloas keeps that layout and hashes it another way, and what tells the two apart is the fork version the aggregate is signed under. The daemon knows Electra's, Fulu's and Gloas's versions on Mainnet, Hoodi and Sepolia, and there it refuses an aggregate of that shape under any other version. On another network it takes Gloas's version from `--gloas-fork-version`; without it, such an aggregate is hashed Electra's way.

Gloas adds three requests. An envelope carries the whole execution payload, which the device can't hold: the daemon hashes the payload and its execution requests, progressive lists and containers ([EIP-7916](https://eips.ethereum.org/EIPS/eip-7916), [EIP-7495](https://eips.ethereum.org/EIPS/eip-7495)), and the device signs the envelope over those two roots, as it signs a block over its body's root. The daemon and the device each refuse an envelope whose `builder_index` is not `BUILDER_INDEX_SELF_BUILD`: a validator signs the envelope of a payload it built itself, and a builder signs its own. A payload timeliness vote is two booleans about a block, and a value that is neither is refused. Proposer preferences carry a fee recipient and a gas limit, checked on the device against the approved ones.

The device signs one request at a time, and the requests that come while it is busy wait in the daemon. They are not served in the order they came. A proposal goes first: its RANDAO reveal, its block and its payload envelope, which are asked one after the other. Between two of them the client builds what it asks for next, which takes it a fraction of a second, and a selection proof started meanwhile would hold the block back for the second a signature takes on the chip: for up to two seconds after a RANDAO reveal, and after a Gloas block, the device waits for the rest of the proposal, and signs only votes and sync committee messages in the meantime. Then the votes and sync committee messages, due a third of the way into the slot (a quarter since Gloas). Then the aggregates, the sync contributions and the payload timeliness votes, the selection proofs, the registrations and preferences, and exits and deposits last. Requests of the same kind keep the order they came in. A request whose client has closed its connection by the time the device is free is not signed: nobody waits for that signature, and a vote signed for nobody would stay in the device's record, which would refuse the same vote asked again. A selection proof or a RANDAO reveal that the device has given is kept, the last 4,096 of them: it depends on nothing but the key and what is signed, and the device keeps no record of it. A client that asks again for one it gave up waiting for gets the same signature when its turn comes, without the device signing it again. What needs no device, `upcheck` and the lists of keys and shares, is answered at once, also while an exit waits for its press.

A RANDAO reveal is also signed before it is asked for. It depends only on the key and the epoch, so the one a proposal asks for can be signed at any time before the slot. A vote, a sync committee message, a block or a reveal names its key's current epoch, and the daemon puts that key's reveals of this epoch and the next in line. Once the device has been idle for 1.5 s, it signs one of them and keeps it with the reveals it has given, so that a proposal takes one signature on the device, the block's, where it took two. Under Gloas, where a block has 3 s, that is the second a signature takes on the chip. The reveal is signed under the fork version the request gives for its epoch: one for an epoch after a fork the request did not know of is signed under the old version and never used. A request that comes while a reveal is being signed waits for it, up to that second. `--randao-ahead no` turns this off.

For a key held as shares, each device's daemon gives a partial signature at `POST /partial/v1/eth2/sign/{key}` and lists its shares at `GET /api/v1/shares`. It does not offer such a key in `publicKeys`: a partial signature is of no use to a validator client. A daemon started with `--combine http://a:9000,http://b:9000,http://c:9000` holds no device. It serves the standard API, asks every signer at once, and answers with the key's signature once two of them have signed. When the request carries its signing root, a partial signature that is wrong is found and left out. It passes each request on as it comes, so that every signer's daemon puts it in its own order, and it closes its connections to the signers when the validator client leaves.

A daemon reaches its device over USB with `--device usb`, and the emulator over TCP. Over USB it opens a Nano S Plus and no other Ledger. Before each duty it asks the device's OS which app is open, so that a command of this app goes to nothing else, and a locked device or a closed app makes the request fail with the reason. A device that was unplugged is opened again when it is back, and has to give the public key the daemon first read from it.

The daemon stops waiting for an answer after three minutes, and an answer can come later than that: an exit waits for a press. Such an answer must not be taken for the next one. The device answers on the USB channel of [the last report it received](https://github.com/LedgerHQ/ledger-secure-sdk/blob/fea5cb38a682720d23b226dcb7781310f62ea85f/protocol/src/ledger_protocol.c#L174), so the daemon sends every command on a channel of its own and leaves out what comes back on another. And while the app owes an answer, Ledger's SDK [refuses every command](https://github.com/LedgerHQ/ledger-secure-sdk/blob/fea5cb38a682720d23b226dcb7781310f62ea85f/io_legacy/src/os_io_legacy.c#L489-L494), the question about the open app included: once that question is answered, nothing is owed. The daemon's tests play these cases against a device written from that code.

The daemons talk to one another over plain HTTP.

To set a device up, and for a derived key's record, the daemon runs one command and exits, while no other daemon holds the device, and the device asks each time. `--enable-network ROOT` enables automatic signing for the network of that `genesis_validators_root`. `--export-record 3 --to key3` stops key 3 and writes its record twice: `key3.record`, the device's own export, which a device with the same recovery phrase takes back with `--import-record key3.record`, and `key3.json`, the same record as an [EIP-3076](https://eips.ethereum.org/EIPS/eip-3076) file in its minimal form, for another signer. `--start-key 3 --from file.json` starts the key from the floor of an EIP-3076 file, the highest source, target and block slot it holds for the key, such as the one the validator client or the signer that held the key before writes. The device refuses a file of another network than the one it is enabled for. A key that never signed anywhere starts with `--start-new-key 3`.

## What is tested

`tests/run.py` drives a test build in [Speculos](https://github.com/LedgerHQ/speculos):

| Test | Source |
| --- | --- |
| 22 examples, one per duty and fork: the signature verifies against the published signing root | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| The same examples as HTTP requests to the daemon, the device behind it. Gloas's examples have no published root: a payload timeliness vote, preferences, and the envelope example made the proposer's own, are signed for a root computed here, the envelope's from the payload and requests roots the daemon computes | same |
| An exit through the daemon, on Mainnet, with the fork data as Prysm sends it and as Lighthouse and Lodestar send it: both signatures verify under Capella's version. On a network the daemon does not know, the exit is refused until that version is given | this repository |
| The order of service. While an exit waits for its press, nothing else is signed and `upcheck` is still answered; a vote and then a block asked meanwhile are signed after the press, the block first. A vote whose client closed its connection while it waited is not signed: asked again, it is signed, and a third time refused by the device's record | this repository |
| RANDAO reveals signed ahead: after a vote, with the device idle, the daemon signs the reveals of the vote's epoch and the next. With the emulator stopped, both are still answered and verify, and the reveal of the epoch after fails. With `--randao-ahead no`, nothing is signed ahead | this repository |
| An aggregate that names no fork, as Lighthouse sends it: the Electra and Fulu examples, sent again without the fork's name, are signed for their published roots. On Hoodi, the Gloas example without its name is hashed Gloas's way under Gloas's fork version, Electra's way under Fulu's, and refused under Deneb's. On another network it is hashed Gloas's way only with `--gloas-fork-version`, and is then signed for its published root | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| Gloas: payload timeliness votes with each of the four pairs of booleans, and a boolean that is neither 0 nor 1 refused. An envelope built by the proposer is signed, and under the block's domain its signature does not verify; the envelopes of builders 0, 1, 2^63 and 2^64-2 are refused. Preferences are signed for the approved fee recipient and gas limit only, and on the enabled network only | this repository |
| Every accept and refuse of the 38 cases matches | [slashing-protection-interchange-tests](https://github.com/eth-clients/slashing-protection-interchange-tests) |
| Aggregates with 38 sizes of bit list, from empty to the 131,072 bits of the limit, in the three forms, against a root computed apart from the device | this repository |
| Exit: reject and approve, what the screen shows. Registration: another fee recipient, gas limit or network is refused | this repository |
| Deposit: the API's example, another key's, is signed by the test build for its published root. On the device: reject and approve, with the screen showing the amount to the Gwei, the withdrawal credentials in full and the network, or the genesis fork version of a network it does not know by name. Credentials with a prefix above `0x02` or a pad that is not zero, and another network's genesis fork version, are refused before the screen. Through the daemon, a deposit of another key and one under a genesis fork version it does not know are refused | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| An exit left a minute on the screen is answered no, with a status of its own, and the device signs the next duty | this repository |
| 2-of-3 threshold: the three pairs sign for the group key, one share does not | this repository |
| Import of a share: 16 ways to tamper with it are refused, the screen shows what is imported, the record starts where the import says and never goes back, three devices sign a vote, a block and a RANDAO reveal as 2 of 3, and a device refuses a second share of a key it holds, in another slot. After a new split of the key, the holders keep their records and a share of the old split combines with nothing | this repository |
| Replacing a device of a 2-of-3 set, with four devices: once the two that stay have their new shares, the old device's share combines with neither. The new device starts from the records their screens showed, refuses every vote that could conflict with one of the old split, and signs the next one with either. The wrong order is run too, and gives a double vote | this repository |
| Three devices with one share each, a daemon in front of each and a combiner: the API's examples are signed for the key, an exit needs a press on the devices, a wrong share is left out, one device down changes nothing, two down and nothing is signed. A takeover too: two devices sign a vote while the third is down, then the third is back and one of the two is gone, and the new pair is refused the vote that surrounds it and a second vote for the same target | [remote-signing-api](https://github.com/ethereum/remote-signing-api) |
| A key derived on the device, across an update. It signs no duty until a press starts it. The export stops it, also after a restart. An export changed in any of 7 places, made for another network or made under another recovery phrase is refused. Its own export starts the key again, on the same install and after an update, and what was signed before is still refused. An older export does not lower the record of the install that made it. After an update it is taken, and a vote is signed twice: there the import screen is the only guard. With the export lost, a key started as new signs its last vote again; started from a floor, it refuses that vote, one that surrounds it, an older one and the block, and a floor below the record of the install does not lower it. A floor of another network is refused | this repository |
| The daemon's commands for a record: a key started as new, its export rejected and nothing written, then approved and written as an EIP-3076 file and as the device's own export, which is not written over. After an update the device takes its own export back. On another install the key starts from the floor of the EIP-3076 file and refuses what the file holds; a file of another network is refused by the device, one with nothing for the key by the daemon, before the screen | this repository |
| EIP-3076 files with five validator clients and Web3Signer, in `tests/interop.py`: the slashing-protection commands of Lighthouse's, Lodestar's, Teku's (26.11.1), Prysm's (7.4.0) and Nimbus's (26.12.0, its beacon node's `slashingdb`) clients, and of [Web3Signer](https://github.com/Consensys/web3signer) 26.12.0 (its `eth2 import` and `eth2 export`, with PostgreSQL 17), import the daemon's file of a key and export the same highest vote and block. Given a run that has ended, such as one of [`devnet/`](devnet/README.md), the files its clients kept start the same keys on a fresh install, the screen showing each file's highest numbers, and the device refuses a vote and a block at them. Run on 2026-12-13 with the files of rehearsals in the emulator: one key each from Lighthouse's, Lodestar's and Nimbus's, 16 from Teku's and 16 from Prysm's | this repository, with the clients |
| Keys used in turn each sign with their own key | this repository |
| The record and the shares survive a restart; double and surround votes are still refused | this repository |
| A write to flash cut by a power loss. The emulator can't cut one, so the test leaves in the saved flash what [Ledger's SDK](https://github.com/LedgerHQ/ledger-device-rust-sdk/blob/3524ed78047d717e9bfd5d93f1287d580281704b/ledger_device_sdk/src/nvm.rs#L139-L143) says a cut can leave: the page being written unreadable, here erased, filled with noise, or half written. The record is the one before the write, and the next vote is signed over the spoiled copy. With no copy left, a key signs no vote and no block, old or new, and comes back only through an import approved on the screen. The page of the settings is spoiled too: nothing is signed until a person enables the network again, and the records are still there. The page of the key states, erased, filled with noise or half written: no derived key signs or gives an export, a share still signs, and each derived key comes back from the record it kept, with a press or with its export | this repository |
| [A model of the record](THREAT-MODEL.md#a-model-of-the-record) in TLA+, checked by TLC: two copies, a power cut at any write, the vote and block rules, the start, export, import and update of a key, and a host that asks for anything. Within its bounds, 2,844,307 states, and 12,201,310 with blocks at two slots, no two slashable messages are signed. TLC finds two in each of five planted faults, and found two in the app before the key states had a checksum | this repository |
| The screen names the network, and the host can't swap it during the approval | this repository |
| Nothing is signed before a network is enabled | this repository |

`tests/spec.py` gives the app the test vectors of [consensus-specs](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.0-beta.6), release v1.7.0-beta.6: the `ssz_static` cases of the containers the device hashes, in both presets and under every fork of the release, from phase0 to Heze, the fork after Gloas, and of the two that the daemon hashes for it. A vector is a container filled with random or extreme values, with the root it has to hash to. The app is given the vector's fields as the duty they make, and its signature has to verify over the vector's root. A container that is the same in several forks has the same vectors under each, and each is run once: 1,805 in all, 1,531 through the app and 274 through the daemon alone.

| Container | Given to the app as | Vectors |
| --- | --- | --- |
| AttestationData | a vote, and the data of an aggregate | 128 |
| BeaconBlockHeader | a block | 128 |
| AggregateAndProof, up to Deneb | an aggregate | 128 |
| AggregateAndProof, Electra and Fulu | an aggregate | 5 |
| AggregateAndProof, Gloas and Heze | an aggregate | 128 |
| ContributionAndProof | a sync committee contribution | 128 |
| SyncAggregatorSelectionData | a sync selection proof | 127 |
| VoluntaryExit | an exit, approved on the screen | 124 |
| ForkData | a network enabled on the screen, and a RANDAO reveal signed for it | 123 |
| DepositMessage | another key's deposit, through a command of the test build | 128 |
| PayloadAttestationData, Gloas and Heze | a payload timeliness vote | 128 |
| ProposerPreferences, Gloas and Heze | preferences, after their fee recipient and gas limit are approved on the screen | 128 |
| ExecutionPayloadEnvelope, Gloas | an envelope, its payload and requests hashed by the daemon | 128 |
| ExecutionPayload and ExecutionRequests, Gloas | to the daemon alone, which hashes them for an envelope | 256 |
| The same two, a list at its limit or one element over it | to the daemon alone: hashed at the limit, refused over it | 18 |

In 73 of the AttestationData vectors the source comes after the target. No vote is made that way and the app refuses to sign one, so all 128 are also hashed as the data of an aggregate, where it refuses nothing. The bit list of an Electra aggregate has a limit that depends on the preset: the 123 vectors of the minimal preset have a root that a device built for mainnet does not compute, and they are left out. For each exit the screen has to show the vector's validator and epoch, and for each ForkData its network in full. A deposit is signed under a domain that names no network, and the release build puts the device's own key in it and asks on the screen: the DepositMessage vectors, deposits of other keys, go through a command that only the test build has.

An envelope carries the block's execution payload and requests, which the device can't hold: the daemon hashes them. Their own vectors go to the daemon first, and the roots it gives back have to be theirs. So do those of a list at its limit, and a list one element over it has to be refused; a list over the minimal preset's lower limits is still within mainnet's, which the daemon keeps to, and those 6 are left out. Then each envelope is hashed in two parts, its payload and requests by the daemon, the rest by the app. The app signs only the envelope of a payload that its proposer built itself: 4 of the 128 vectors are, and the command of the release build signed those and refused the 124 others, which name another builder. A command that only the test build has signs every envelope, so that each root is checked.

Six controls check the test: the signature of a block, of a RANDAO reveal, of a deposit or of an envelope must not verify over another vector's root, nor a deposit's under a domain that names the network, and an aggregate of Electra or of Gloas, hashed in the layout of the fork before, must not verify over its own.

SigningData, the root and the domain that a signature is made over, is checked by every signature above. A RANDAO reveal, an aggregation slot proof and a sync committee message sign one number or one root, which leaves no container to test, and a builder registration is not a consensus-specs container. The release's BLS vectors sign a given message with a given private key, while the app signs only a root it has hashed itself from a duty's fields: they cannot be given to it.

`tests/faults.py` breaks the app on purpose, one fault at a time (45 of them), and checks that the suite notices each one.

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

The device signs one duty at a time and keeps up to 32 derived keys ready, so the votes of keys that fall in the same slot wait for one another, a second each. A vote is asked [a third of the way into the slot](https://github.com/ethereum/consensus-specs/blob/4285d8aeeb2da9b19fa0eb2c80240671601be2ba/specs/phase0/validator.md#attesting) at the latest, and the aggregators [send theirs at two thirds](https://github.com/ethereum/consensus-specs/blob/4285d8aeeb2da9b19fa0eb2c80240671601be2ba/specs/phase0/validator.md#broadcast-aggregate): three votes fit in those four seconds if their aggregation slot proofs were asked before the slot, and a fourth can miss the aggregate. A validator votes in one of the 32 slots of an epoch. If each key's slot is drawn evenly and independently of the others, a vote is the fourth of its slot or later once in 4,000 with 8 keys on the device, 3 times in 1,000 with 16, and 2 times in 100 with 32. That is arithmetic on the measured second, not a measurement: two keys have signed on the chip, and their votes fell in the same slot [six times in 103 epochs](#two-validator-clients). The emulator ran 8, 16 and 32 keys at the chip's pace, [below](#the-rest-in-the-emulator).

Gloas shortens [these deadlines](https://github.com/ethereum/consensus-specs/blob/dbc6c68e3607c217009fcec8ef56db3461978ff7/specs/gloas/validator.md#time-parameters): a vote and a sync committee message are due a quarter of the way into the slot, 3 s, and aggregates and contributions at half, 6 s. Two votes fit in those three seconds and a third can miss the aggregate: under the same draw, a vote is the third of its slot or later 6 times in 1,000 with 8 keys, 3 times in 100 with 16, and once in 10 with 32. A proposer that builds its own payload signs a third time, the envelope, due at half of the slot, and a member of the payload timeliness committee signs its vote by three quarters. And a block has to be out before 3 s, not 4, for the votes of its slot. Of the 21 blocks the chip signed before Gloas, 13 came back later than that: at 3.20 and 3.49 s in the first run, where the clients asked late, and eleven times at 3.88 to 4.04 s with both keys in the sync committee, where the proposal's signatures waited behind others. Of the six it signed under Gloas, [two reached the node too late](#gloas) for the votes of their slots.

## Two validator clients

On 2026-12-12 the validator clients of Lodestar 2.0.0 and Lighthouse 8.3.3 did their duties through the daemon on that Nano S Plus, each for one key of the device, on a test network made for the run.

The network has 640 validators, the mainnet preset with its 12-second slots, and Fulu from genesis. One Lodestar beacon node ran it with its mock execution engine, and held the keys of the 638 other validators itself. The device's keys 1 and 2 took the place of two validators' keys in the genesis file, and each client was given the daemon as its remote signer: Lodestar with `--externalSigner.urls`, Lighthouse with a `web3signer` validator definition. Node and clients ran in WSL and the daemon on Windows, where the device was plugged in; a relay written for the run passed the requests from one to the other and logged each of them. The scripts that start such a network are in [`devnet/`](devnet/README.md).

In its first 103 epochs, 10 h 59 of the chain:

| | Lodestar's client, key 1 | Lighthouse's client, key 2 |
| --- | --- | --- |
| Votes included in the next block | 103 of 103 | 103 of 103 |
| Aggregates the node took | 103 of 103 | 103 of 103 |
| Blocks proposed, and on the chain | 6 of 6 | 4 of 4 |

A committee of this network has 20 validators, few enough that every member aggregates: each key signed three times per epoch, the aggregation slot proof, the vote and the aggregate, and twice more for a block. No slot was left without a block, from the third epoch on each was finalized two epochs later, and both validators were paid their head, target and source rewards in every one. Neither client logged an error or a warning, and the node refused none of their votes, aggregates or blocks.

The device was asked for 639 signatures and gave them all:

| Request | Client | Count | Median | Fastest | Slowest |
| --- | --- | --- | --- | --- | --- |
| vote | Lodestar | 103 | 977 | 903 | 1,082 |
| vote | Lighthouse | 103 | 973 | 900 | 1,065 |
| aggregation slot proof | Lodestar | 104 | 960 | 891 | 1,053 |
| aggregation slot proof | Lighthouse | 103 | 960 | 888 | 1,052 |
| aggregate and proof | Lodestar | 103 | 1,017 | 939 | 1,115 |
| aggregate and proof | Lighthouse | 103 | 1,015 | 935 | 1,117 |
| block | Lodestar | 6 | 971 | 957 | 980 |
| block | Lighthouse | 4 | 964 | 929 | 998 |
| RANDAO reveal | Lodestar | 6 | 962 | 946 | 981 |
| RANDAO reveal | Lighthouse | 4 | 954 | 919 | 1,001 |

Times in milliseconds, as the relay saw them. Twenty requests found the device busy and waited, 1,076 ms at most. Six times the two keys voted in the same slot, and the second vote waited a second for the first: all twelve were in the next block.

A proposal is two signatures in a row, the RANDAO reveal and then the block. Ten blocks were proposed: the clients asked for the reveal up to 1.6 s into the slot and had the signed block 1.92 to 3.49 s into it, before the third of the slot at which its committee votes.

### The sync committee, an exit and the lock

That afternoon the run was stopped, in its 105th epoch, and a second chain was started for the same device. Two other keys of the device, 3 and 4, took the place of two validators that sit in the first sync committee, one seat each, and that propose at slots 17 and 14. Lodestar's client had key 3 and Lighthouse's key 4.

**Sync committee.** There a key signs a message and a selection proof at every slot, and a contribution when it is picked to aggregate. In the first two epochs the device was asked for 350 signatures and gave them all. Each key's 63 messages were in the sync aggregate of the next block; no message is made for the genesis slot. The clients published 17 contributions and the node refused none, each key's two votes were in the next block, and neither client logged an error or a warning.

| Request | Client | Count | Median | Fastest | Slowest |
| --- | --- | --- | --- | --- | --- |
| sync committee message | Lodestar | 63 | 958 | 889 | 1,009 |
| sync committee message | Lighthouse | 63 | 961 | 890 | 1,012 |
| sync selection proof | Lodestar | 63 | 959 | 889 | 1,015 |
| sync selection proof | Lighthouse | 126 | 960 | 892 | 1,013 |
| sync contribution and proof | Lodestar | 9 | 993 | 938 | 1,028 |
| sync contribution and proof | Lighthouse | 8 | 984 | 943 | 1,017 |

Times in milliseconds, without the wait. Lodestar's client asks for one selection proof per slot. Lighthouse's asks at its start for those of [the next two epochs](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/src/lib.rs#L507), 64 for a validator with one seat, then one per slot: on the chip that first queue took a minute and a half, and no message was missed behind it. With four signatures or more to give in every slot, half of the requests found the device busy, and the longest wait was 2.9 s.

**A proposal in the middle of it.** Each key proposed a block in those two epochs. Both times the client asked for the RANDAO reveal as the slot began, the two signatures waited 1.9 s in all behind sync committee signatures, and the signed block was back 3.88 and 3.89 s into its slot. That was in time, by a tenth of a second: the 20 validators of the slot's committee voted for the block, and the next block held all 512 seats of the sync committee.

**Exit.** From epoch 2, where this network allows it, an exit was asked through each client's own command, `lighthouse validator-manager exit` through its client's HTTP API and `lodestar validator voluntary-exit` with the signer's address, and a person answered on the device. The first, for key 4, was rejected on the screen after 21 s. Lighthouse's client waits [12 seconds](https://github.com/sigp/lighthouse/blob/57c2abc13078bf949e4d19df6178a644b064c32c/validator_client/initialized_validators/src/lib.rs#L45) for the signer unless the validator's definition sets `request_timeout_ms`, and it had given up; the daemon answered `rejected on the device` and the node received nothing. The second, for key 3, was approved after 17 s. Lodestar's client [sets no limit](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/util/externalSignerClient.ts#L174): the node took the exit, and the validator was `active_exiting` one slot later. The device signs nothing while an exit is on its screen, for any key. Each of the two cost both keys their sync committee messages of two slots. A vote asked in that time waited 7.8 s and was still in the next block.

**The lock.** The device's automatic PIN lock was then set to one minute, and the app opened again. Within two minutes the device locked itself, while it was signing. It stayed locked for a minute and a half, and the daemon answered each of the 29 requests of that time with `the device is locked: enter its PIN`. Once the PIN was entered the app was still open, and the next request was signed in 946 ms: the key was not derived again. Each time the app was closed to change the setting, the requests were answered with `no app is open on the device: open "ETH Validator"`, and the first signature after it was opened again took 6.2 s. A vote that fell while the app was closed was lost, as were the sync committee messages of the slots when it was closed or locked.

**Builder registration.** Both clients were then started again with the builder flow (`--builder`, `--builder-proposals`), for a fee recipient and a gas limit approved once on the device's screen. The device signed the 12 registrations they asked for, one for Lodestar's client and one per slot for Lighthouse's, in 1.2 s each. The node had no builder and no relay received them, so each signature was checked here against the registration's root, computed from its fields: 12 of 12.

**Through the night.** The run went on under both clients, without the builder flow, until the computer it ran on was restarted the next afternoon: 235 epochs, 25 hours of the chain, and 33,093 signing requests, none of which failed after the lock above. Key 4's validator had its vote in the next block in 234 of the 235 epochs. Key 3's validator had exited, and kept its seat in the sync committee, as a validator does until the period ends. Of the 15,038 sync committee messages the two keys owed, 14,934 were in the next block's aggregate. The others fell in the epochs of the exits and the lock above; in epoch 64, five and six of them, though the device had signed every message of that epoch within 3 s of its slot, in an epoch where the rewards of a correct vote were lower, a sign that other validators' votes were missing too; and one per key in each of the nine epochs where key 4 proposed again: those blocks were late for the sync committee, [below](#what-is-missing).

### Gloas

On the evening of 2026-12-13 the device ran for two hours on a third network, which forks to Gloas at its second epoch, with the daemon as it is now. The app was installed again, its keys 3 and 4 were started as new, and the fee recipient and gas limit of their preferences were approved once on the screen. The two keys took the place of two validators that propose in the first slots after the fork, key 3 under Lodestar's client and key 4 under Lighthouse's. The network was otherwise like the one above: 640 validators under one Lodestar node.

Over the 17 epochs watched, each validator had its 17 votes in the next block, all with the right head, and no slot was left empty. The device was asked for 175 signatures and gave them all, in 894 to 1,050 ms each, and the node refused nothing the clients published: 38 votes and as many aggregates, 36 payload timeliness votes, six sets of preferences, and six blocks, all on the chain, each followed by its envelope. Lighthouse's client logged at every slot the error it logs [in the emulator](#the-rest-in-the-emulator), and Lodestar's logged none.

| Slot | Client | Reveal asked | Block back | Envelope back | The slot's votes named |
| --- | --- | --- | --- | --- | --- |
| 42 | Lodestar's | 0.73 | 3.00 | 4.10 | the parent |
| 43 | Lighthouse's | 0.01 | 2.49 | 3.60 | the block |
| 227 | Lodestar's | 0.92 | 2.99 | 4.10 | the block |
| 312 | Lighthouse's | 0.00 | 2.44 | 3.54 | the block |
| 382 | Lodestar's | 0.00 | 2.97 | 4.05 | the block |
| 400 | Lighthouse's | 1.30 | 3.25 | 4.27 | the parent |

Seconds into the slot, as the relay saw them. The votes are the 20 of each slot's committee, all of validators the node held.

Under Gloas a block has to reach the votes of its slot before 3 s. Between the reveal and the block, Lodestar's node waits for a builder's bid: half a second here, and [not past 2 s into the slot](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/beacon-node/src/api/impl/validator/index.ts#L1028-L1038), a cutoff its code [marks to revisit](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/beacon-node/src/api/impl/validator/index.ts#L129-L134) for Gloas. A reveal asked as the slot begins puts the block back at 2.5 s, as in slots 43 and 312. A reveal asked half a second to a second late has the node give the block at 2 s, and a second of signing brings it to 3 s, the deadline itself. That happened three times. Lodestar's client asked for the reveal 0.73 and 0.92 s into slots 42 and 227, with the device idle; in slot 382 it asked at once, but the reveal waited 0.96 s for an aggregation slot proof that Lighthouse's client had asked 2 ms before. Two of those blocks reached the node in time, by 5 and 29 ms. The third, in slot 42, reached it at 3.11 s, and the votes of its slot named the parent. In slot 400 Lighthouse's client asked for the reveal 1.30 s in: it logged nothing, even at its debug level, from 7.3 s into the slot before until then, and its usual requests at the start of a slot reached the node 1.17 s later than in its other slots. The logs do not say why. That block reached the node at 3.30 s, and the votes of its slot named the parent too. Both blocks stayed on the chain, and in each of those two epochs the two validators' rewards for the head were a 32nd smaller, 95,900 Gwei instead of 98,994: 20 votes of the 640 had missed it. The RANDAO reveal depends only on the epoch: signed before the slot, it would have had each of the six blocks back by 2.8 s. That is arithmetic on the times above, not a measurement.

Each envelope was back by 4.27 s, before the 6 s at which it is due, and each payload timeliness vote by 4.15 s, before the 9 s by which it is due. Six of the 38 votes were back 3.02 to 3.15 s into their slots, just past the 3 s: a client asks for its vote once the slot's block is in, and in five of those slots the node had published that block itself only 1.92 to 2.01 s in; in the sixth the block was there from 0.65 s, and Lighthouse's client asked at 2.08 s, just before its payload came. The five of those votes in the epochs watched were in the next block, with the right head.

### Linux, power cuts and a reinstall

Later that evening the daemon held the device from Linux: its release build of `4525568`, in WSL 2 on the same computer (kernel 6.6), with the Nano S Plus handed over from Windows by [usbipd-win](https://github.com/dorssel/usbipd-win) 5.3.0. Linux showed the device as two hidraw nodes, and the daemon found it there with no change. Asked for two RANDAO reveals the chip had signed from Windows, it gave the same two signatures, in 975 ms each.

The hand-over between Windows and Linux can stall. Once, after the device was plugged back in, it passed nothing for seven minutes: not even a request for the name of the open app was answered, until the hand-over was undone (`usbipd detach`) and usbipd-win handed the device over again by itself. A computer that runs Linux has no such step, and that has not been run.

A Nano S Plus takes its power from the USB cable, so pulling the cable cuts it. Key 3 signed a vote and then a block, in turn, for epochs from 2000 on, while the cable was pulled ten times by hand: 579 signatures in 33 minutes, seven cuts during a vote and three during a block. Each time the device was back and the app open, the daemon was asked for a vote at the last target signed and a block at the last slot signed, with other data: the device refused both, every time, so the record had not gone back. The request in flight when the cable was pulled was asked again with other data, and was refused each time: its record had been written before the power went. None of the ten cuts fell before or during that write, so they do not show what a cut in the middle of a write leaves; the tests apply that damage to the emulator's saved flash. Before the ninth cut, the request in flight had already gone 40 s without an answer, which looks like the hand-over stalling. The device was signing again 25 to 206 s after each cut, the time to plug it back in, open the app and have it handed over, and 462 s after the eighth, the stall above.

Then the app was installed again, which empties its memory as an update does. First an exit was asked for key 3 and nothing was pressed: after 62.4 s the daemon answered `403`, `not answered on the device within a minute`. Keys 3 and 4 were exported, each approved on the screen: key 3 with the last vote and block of the power cuts, target 2297 and slot 73477, and key 4 with those of the Gloas run, target 18 and slot 400. The first try of each export was left on the screen, and after a minute the daemon said that nothing had changed. The app was deleted and the same release build loaded again with ledgerblue. Once the network was enabled again, key 3 took back its own export and key 4 started from the floor of its EIP-3076 file, each approved on the screen; asked before the network was enabled, both had been refused. The device then refused key 3 a vote at target 2297 and a block at slot 73477, and signed the next of each, and refused key 4 a vote at target 18 and a block at slot 400, and signed its vote for target 19. The install had also emptied the fee recipient and gas limit approved on the screen: until they were approved again, the device refused every proposer preference with `the device has approved another fee recipient or gas limit`.

### Gloas with the sync committee

At 20:45 that evening the device started on a fourth network, for 72 hours planned. It forks to Gloas at its second epoch, as [above](#gloas), and four keys of the app take the place of four validators: keys 0 and 1 under Lodestar's client, keys 2 and 5 under Lighthouse's, and keys 0 and 2 sit in the sync committee. The daemon is the release build of `4525568`, on Linux as above. The run ended at 00:35, when the computer was shut down, after 34 whole epochs; the figures below are those of the 34.

The device signed 5,260 times. It refused 24 proposer preferences, all in its first four minutes, before the fee recipient and gas limit were approved on its screen again after the reinstall, and nothing after that. Each validator had each of its 34 votes in a block: all in the next slot, but for one vote whose next slot was left empty. The sync committee messages of key 2, under Lighthouse's client, were in 1,078 of the 1,084 aggregates they were due in, and those of key 0, under Lodestar's, in 1,014.

Key 0 loses its messages to the daemon's order. Lodestar's client signs the slot's sync selection proof [as the slot begins](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/services/syncCommittee.ts#L78-L80), [before](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/validator/src/services/syncCommitteeDuties.ts#L125-L137) it makes the slot's message, and the daemon put that proof behind the votes and payload timeliness votes of every key. In slots 64 to 230, 16 of the 17 messages of key 0 that came back after 5.5 s into their slot had waited that way; the contributions are made at 6 s. Key 0 lost 1 to 5 messages an epoch until epoch 20, and 0 to 2 after it; why it lost fewer was not looked into.

Six blocks were proposed, all on the chain. The first three went through a relay of this test that passed one request at a time and held the others in its own queue. Blocks 34 and 37 came back 5.33 and 5.80 s into their slots and their envelopes after 7 s, past the 6 s at which they are due, and slots 36 and 39 were left empty. Block 159 waited 2.43 s in that relay, and came back 4.93 s in. At 21:22 the relay was replaced by one that passes each request through, as a validator client does. Since then the blocks came back 2.99 to 3.71 s into their slots: the clients asked for the RANDAO reveal 0.41 to 0.73 s in, and it took 1.18 to 1.96 s, behind the signatures the start of a slot brings. The daemon now [signs the reveal ahead](#the-daemon), while the device is idle; that has run in the emulator only.

### The rest, in the emulator

The same network also ran with the app in the emulator and the two clients unchanged: as a rehearsal before each run on the device, and for what the device was not asked. Nothing below ran on the chip.

The first rehearsal found a fault. The beacon node refused the aggregates of Lighthouse's client as badly signed: the daemon took a request that names no fork for the layout from before Electra. It now reads the layout from the aggregate, and the node takes them.

**Sync committee, exits, registrations.** What the device did over two epochs, the emulator did over six: every block from the second on held both seats, 191 blocks, and the clients published 53 contributions, none refused. Each client's exit command was run both ways, rejected and approved. 309 registrations were signed and checked against their root; refused by the node, Lighthouse's client signed a new one at every slot, and Lodestar's kept the one it had. In one run nobody pressed for 3 minutes 40 while an exit was on the screen: that epoch one validator's vote was not included, the other's came three blocks late, and each missed 18 or 19 of its 32 sync committee messages.

**Two clients on one key.** The mistake that gets a validator slashed: a second client, Lighthouse's, was started on the key that Lodestar's client was running. Each epoch the two asked for the validator's vote within a tenth of a second. The app signed the first and the daemon answered the second with `412`: five votes signed and five refused in five epochs. Both had asked for the same vote; the record keeps epochs and no root, and refuses a second signature for a target whatever it holds. At slot 17 the validator had a block to propose and the node built one for each client: two different blocks, with another state root and another body root. The first was signed and the second refused. The chain has one block at that slot, and the validator was not slashed.

**At the chip's pace.** The emulator answers in 65 ms where the chip takes about 970. Before the second run on the device, a rehearsal held every answer back by the difference, with both keys in the sync committee. It had the two blocks back 4.2 s into their slots, after their committees had voted for the parent. On the chip the same two blocks were back at 3.9 s, and their committees voted for them.

**Nimbus's client and Vero.** The validator client of [Nimbus](https://github.com/status-im/nimbus-eth2) 26.12.0 and [Vero](https://github.com/serenita-org/vero) 1.4.2, a validator client made for remote signers, then took the place of the two others, with a key each and both keys in the sync committee. Nimbus's client is given the daemon in a `remote_keystore.json`, Vero with `--remote-signer-url` or through its key manager API. Neither sends the signing root with a request, as Lodestar's and Lighthouse's do.

Their first hour found two faults in the daemon. It knew an aggregate's fork by a name in capitals, and Nimbus's client writes it in small letters: the aggregate was hashed the old way, and the node refused the nine of that hour as badly signed. And an exit rejected on the screen was answered `500`, an answer after which Nimbus's client [asks again](https://github.com/status-im/nimbus-eth2/blob/51b25eb399f41c94937527c93669affba5664332/beacon_chain/spec/eth2_apis/rest_remote_signer_calls.nim#L279-L304): the exit came back on the screen and stayed there 116 s, and the device signed nothing meanwhile. The daemon now reads the name either way, and answers a rejection with `403`, which that client takes as final.

With both corrected, the hour was run again at the chip's pace, every answer held back to about a second: 1,240 requests, all signed, and the node refused no vote, aggregate or block. Over the eight epochs that were watched, the validator under Nimbus's client had its 8 votes in the next block, its block on the chain, and 254 of its 255 sync committee messages in the next block's aggregate. Vero was given its key through its key manager API, which opens when the chain starts, so its duties began in the second epoch: from there its validator had every vote in the next block, every sync committee message in the aggregate, and its block on the chain. Vero warns when a signature takes more than [half a second](https://github.com/serenita-org/vero/blob/ba458822ac31e591f9c40e283b79533b6405a634/src/services/attestation.py#L52) and publishes it when it comes: with this chip it warns at most duties, and nothing is lost.

**How long a client waits.** Nimbus's client gives a signer [three seconds](https://github.com/status-im/nimbus-eth2/blob/51b25eb399f41c94937527c93669affba5664332/beacon_chain/validators/validator_pool.nim#L29-L30) for a signature. Vero gives [five](https://github.com/serenita-org/vero/blob/ba458822ac31e591f9c40e283b79533b6405a634/src/providers/remote_signer.py#L147) for a block, a RANDAO reveal, a vote and a sync committee message, and [ten](https://github.com/serenita-org/vero/blob/ba458822ac31e591f9c40e283b79533b6405a634/src/providers/remote_signer.py#L132) for the rest. Lighthouse's client gives twelve, and Lodestar's sets no limit. The one sync committee message that Nimbus's validator missed was asked two seconds into a slot where the other key had four signatures to get, a builder registration among them: it waited 2.7 s for its turn, and the client had left when it was signed. In a second hour the relay passed the most urgent waiting request first, a block before a vote, and a registration or an exit last: that validator had all 255. The daemon now orders the requests waiting for the device that way itself, [above](#the-daemon).

An exit asked through a client's key manager API is under the same limit. Approved or rejected at once, it went as it should under both clients: the node took the approved one, and the rejected one came back as an error. Left 20 s on the screen, it was given up by Nimbus's API after 3.1 s and by Vero's after 10.8 s, and it stayed on the screen until the press, with the duties of both keys waiting behind it.

**How many keys.** On the night of 2026-12-12 the network ran an hour at a time with 8, 16 and 32 keys of the app, every answer held back to the chip's pace and all the keys under one validator client. Those rehearsals had the daemon as it was before it served proposals first: the relay passed the requests on one at a time, in the order they came, and the device signed those whose client had already left.

| Keys | Client | Votes in the next block | Blocks on the chain | Device busy |
| --- | --- | --- | --- | --- |
| 8 | Vero | 62 of 64 | 8 of 8 | 7 % |
| 16 | Vero | 54 of 128 | 1 of 8 | 84 % |
| 16 | Nimbus's | 127 of 128 | 7 of 7 | 13 % |
| 16, two of them in the sync committee | Lodestar's | 127 of 128 | 9 of 9 | 47 % |
| 32 | Lodestar's | 252 of 256 | 18 of 18 | 27 % |
| 32 | Lodestar's, told not to skip a slot | 256 of 256 | 18 of 18 | 27 % |
| 32 | Nimbus's | 250 of 256 | 18 of 18 | 27 % |

Votes and blocks of the eight epochs watched; the device's time over the hour.

This network gives the device more aggregates than mainnet would. The [specification](https://github.com/ethereum/consensus-specs/blob/4285d8aeeb2da9b19fa0eb2c80240671601be2ba/specs/phase0/validator.md#aggregation-selection) picks about 16 aggregators in a committee, and every member of a committee of fewer than 32. Here a committee has 20 members, so every vote was followed by an aggregate, asked 8 s into the slot; in mainnet's committees of several hundred, a few votes in a hundred are.

Under Lodestar's client with 32 keys, the 4 votes lost were in slots that the client skipped. Five times in the hour four keys aggregated in one slot: their aggregates were signed one after the other, about 1.06 s each, the last was back 12.26 to 12.76 s into the slot, after its end, and the client then [skipped](https://github.com/ChainSafe/lodestar/blob/edba9f746c83bb6612595b38602893f66fcfec3c/packages/state-transition/src/util/clock.ts#L105-L124) the whole of the next slot, the votes due in it included. Told not to, with a hidden option, `--clock.skipSlots=false`, it had all 256 votes in the next block, though five aggregates came back after the end of their slot, the latest 12.77 s into it. With 16 keys, two of them in the sync committee, its one lost vote was in a slot skipped the same way, after a slot that had asked for eleven signatures.

Nimbus's client, started before genesis, begins with slot 1: in both its runs it never asked for the vote that one validator had in slot 0. With 32 keys it lost five more to its three seconds: they waited 2.7 to 2.9 s for their turn and were signed after it had given up. Four were the fourth vote of their slot, and the other waited behind aggregation slot proofs asked two slots ahead.

Vero asks for the aggregation slot proofs of all its keys at once, ahead of the epoch, and gives up on them after ten seconds: with 16 keys at a second each, most of the batch is never back in time, and Vero asks for it again. Over the hour it asked for 2,692 proofs, the device was busy 84 % of the time, 801 of the proofs were signed after Vero had left, and the votes waited behind them: 54 of 128 were in the next block, and 2 more in the one after. With 8 keys the proofs of a batch were all back in time and Vero failed no update, but two votes asked while a batch was being signed waited behind it, up to 7.4 s, and came back more than 8 s into their slot (8.97 s for the later), after Vero had given up on them at five: 62 of 64 votes were in the next block.

**In the sync committee.** With two keys in the sync committee, the client asked the device for a selection proof and a message for each of them every slot: 1,160 of the hour's 1,682 requests, and the device was busy 47 % of it. The two keys were in 254 of the 255 sync aggregates of the eight epochs watched. The other was slot 1's, at the start of the hour: the client sent its messages 8.72 s into the slot, too late for the contributions, made at 8 s. After those epochs the block of slot 289 came back 5.49 s into its slot: its RANDAO reveal had waited 1.6 s behind an aggregation slot proof and a sync selection proof, and the block 1.9 s behind one more of each. By then the committee had signed its parent as the head, and when the next block was built the node had contributions for the parent only, as happened [on the chip](#what-is-missing).

**The daemon's own order.** The same 16 validators under Vero then ran with the daemon putting the requests in its own order, a proposal first and the votes before the selection proofs, and dropping a request whose client has left: 127 of 128 votes were in the next block and the 7 blocks were all on the chain, where the old order had 54 and 1; the vote missing was due in slot 0, which Vero did not ask for. Vero still asked for its proofs again and again. Its duty updates failed 173 times in the hour, each on a batch of selection proofs not back within its ten seconds; the device, busy 61 % of the time, signed 2,063 proofs, more than ten times each, and the daemon dropped 699 whose client had left. With the daemon also keeping the proofs and reveals it has given, the same hour had the same 127 votes and 7 blocks, and Vero's duty updates failed 11 times: the device signed 176 proofs, it was busy 13 % of the time, and the daemon dropped 63 requests.

The hour of 16 keys with two in the sync committee, under Lodestar's client, ran again in the daemon's order: the 128 votes were all in the next block, and the nine blocks of the epochs watched and that of slot 289 were published 2.79 to 2.87 s into their slots, and 3.73 s once, where the old order had them at 2.96 to 3.94 s, and at 5.49 s in slot 289. The two keys were in 253 of the 255 sync aggregates. They missed slot 1's, whose messages the client sent 8.18 s into the slot, and slot 207's, where it asked for no sync committee message, after a slot of eleven signatures whose last came back after the slot's end. With the device also kept for the rest of a proposal, the same hour again had all 128 votes in the next block, and nothing was signed between a reveal and its block: seven of the ten blocks were published 1.87 to 1.94 s into their slots, two at 2.81 and 2.82 s, behind a selection proof under way as the slot began, and one at 1.10 s, its reveal kept from the same key's block earlier in the epoch. The two keys missed only slot 207's sync aggregate: slot 1's messages went out at 7.81 s this time, before the contributions.

**Teku's and Prysm's clients.** The validator clients of [Teku](https://github.com/Consensys/teku) 26.11.1 and [Prysm](https://github.com/OffchainLabs/prysm) 7.4.0 then ran that hour of 16 keys, two of them in the sync committee, in the daemon's order and with the device kept for the rest of a proposal. Each is given the daemon with `--validators-external-signer-url` and the keys with `--validators-external-signer-public-keys`. Teku's client reads the network's settings from the node; Prysm's needs them in a file, and read the one the other clients were given once its values were unquoted and the fork after Gloas, scheduled for no epoch here, had a version of its own.

Under Teku's client the nine blocks were on the chain, published 1.87 to 2.00 s into their slots, and 1.13 s once, its reveal kept. The two keys were in all 255 sync aggregates, and 126 of the 128 votes were in the next block: the other two were due in slot 0, which the client did not ask for. It asks for a sync selection proof late in the slot, so nothing came before a reveal. But it asks for the aggregation slot proofs of all its keys at once, ahead of each epoch, and gives a signer five seconds by default: it gave up on 132 of the hour's 176 proofs, each logged as `Failed to schedule aggregation duties`, and the device signed 35 aggregates, where under Lodestar's client it had signed 144. With `--validators-external-signer-concurrent-limit=1`, which sends those proofs one at a time, the client gave up on none and the device signed 122 aggregates; with `--validators-external-signer-timeout=30000`, it gave up on 8, all at its start, and the device signed 115. Either way the client schedules an epoch's votes once it has that epoch's proofs. At its start it had 32 to get, half a minute of the device, and four votes, two with the longer timeout, were included two to five blocks late; after its first minute every vote was in the next block.

Under Prysm's client the nine blocks were on the chain too, but published 3.90 to 3.97 s into their slots, and 2.98 s once: as each slot began the client asked for the selection proofs of the two keys in the sync committee, and the reveal came after them. Gloas leaves a block 3 s. At the first slot of each epoch it asked for the aggregation slot proofs of all 16 keys, about 15 s of the device, and the duties of that slot ran out of time, logged as `context deadline exceeded`: each key's sync committee message of the first slot of each of the seven epochs watched after the first was missing, 248 of 255 aggregates, and the two votes due in slot 224, the only two of the 128 not in the next block. After the epochs watched, a block due in slot 289, the second slot of an epoch, came back 8.01 s into its slot, long after the third of the slot at which its committee votes: its reveal had waited behind that burst and the two sync selection proofs. With 8 keys, over the five epochs it ran before the computer was restarted, the burst took half the time and every vote was in the next block; the sync committee messages of each epoch's first slot still missed the aggregate, and the blocks still came back 3.94 to 3.97 s into their slots, and 3.01 s once.

**Gloas.** A rehearsal on 2026-12-13 had the network fork to Gloas at its second epoch, with four keys of the app in the place of four validators, two under each client, at the emulator's pace. In the hour the app was asked for 169 signatures and gave them all. Each of the six blocks it signed was followed, two tenths of a second later, by the envelope of the payload the node had built for it: the node published each envelope as it came, and the next block was built on that payload every time. The app also signed the preferences of each of those proposals, for the fee recipient and gas limit approved on its screen, and 33 payload timeliness votes. Over the eight epochs watched, 31 of the 32 votes were in the next block and no slot was left empty; the other vote was due before Lighthouse's client had started, and was never asked for. From the fork on, Lighthouse's client logged an error at every slot: it still sends the node its fee recipient through `prepare_beacon_proposer`, which Lodestar's node refuses since Gloas. It signed the preferences all the same, and Lodestar's client logged no error or warning. A second rehearsal, an hour at the chip's pace with the daemon in its own order, had one key under each client and the fork at the same epoch: the 88 signatures asked were all given, each validator had its 8 votes in the next block, the three blocks they proposed were on the chain, and no slot was left empty. Each block was back 2.44 to 2.48 s into its slot, within the 3 s that Gloas leaves it, and its envelope at 3.55 to 3.58 s: the reveal took a second, the node waited half a second for a builder's bid, and the block took another second. On the chip, the same network ran for two hours, [above](#gloas).

The runs do not show everything. On the chip no share was used. No relay took a registration. Nimbus's, Vero, Teku's and Prysm's clients ran in the emulator only, and Vouch was not run. Gloas ran for two hours in the emulator and two on the chip with one key per client, and then for nearly four hours on the chip [with the sync committee](#gloas-with-the-sync-committee), with four keys.

## What is missing

- **Days of duties on a device.** The longest run is twenty-five hours, of two keys under two validator clients, and the flash wear is not measured. The sync committee was checked over 235 epochs of the 256 that a seat lasts. The shares have not run on the chip; the export and import of a record have, [across a reinstall](#linux-power-cuts-and-a-reinstall).
- **A power cut during a write.** The flash is laid out for what Ledger's SDK says of a write that is cut, and the tests apply that damage to the emulator's saved flash. On the chip the power was cut ten times while it signed, and the record never went back, but no cut fell during a write: [above](#linux-power-cuts-and-a-reinstall).
- **The automatic lock.** A locked Ledger answers no command, so its automatic PIN lock has to be turned off while it signs, as [Tezos bakers](https://github.com/trilitech/ledger-app-tezos-baking#readme) do: set to one minute, it [locked the device in the middle of its duties](#the-sync-committee-an-exit-and-the-lock). The device should be used for nothing else and kept where only the operator reaches it. The app does not lock the device when it is closed yet.
- **More clients.** Lodestar's and Lighthouse's validator clients ran on the device; Nimbus's, Vero, Teku's and Prysm's [in the emulator only](#the-rest-in-the-emulator), all against one Lodestar node. Teku's client needs `--validators-external-signer-concurrent-limit=1` to get its aggregation slot proofs from a device this slow, and Prysm's loses what is due in the first slot of an epoch: its sync committee messages with 8 keys or 16, and with 16 its votes too. Vouch did not run: it signs through Dirk or with keys of its own, and takes no remote signer of this kind. No relay has taken a registration.
- **Gloas on the device.** Lodestar's and Lighthouse's clients asked for the three Gloas duties for two hours [on the chip](#gloas), one key each, and for two [in the emulator](#the-rest-in-the-emulator). It then ran for nearly four hours with the sync committee, [four keys](#gloas-with-the-sync-committee), not more. There a proposal is three signatures in a row. Lodestar's node waits half a second for a builder's bid before it gives the block to sign, but not past 2 s into the slot, and the block is back a second later: at 3 s, the deadline itself, or after it, when the client asks for the reveal half a second late or more. Two of the six blocks missed it.
- **USB from Linux.** The daemon has held a device from Linux in WSL 2 only, with the device handed over from Windows by usbipd-win, which stalled once in an evening: [above](#linux-power-cuts-and-a-reinstall). It has not run on a computer that runs Linux.
- **Other signers' files.** The daemon writes a derived key's record as an EIP-3076 file and starts a key from the floor of one. In the emulator, the slashing-protection commands of Lighthouse's, Lodestar's, Teku's, Prysm's and Nimbus's validator clients and of Web3Signer imported its file and exported the same record, and the files those clients kept during runs started the device's keys. Web3Signer has not run in front of a network here, so no file it kept has started a key. Vero keeps no record of its own: it [relies on the signer's](https://github.com/serenita-org/vero/blob/ba458822ac31e591f9c40e283b79533b6405a634/docs/docs/reference/slashing_protection.md), here the device's. Vouch's records were not tried.
- Creating the shares between the devices (a DKG), so that the key never exists whole. Today it is split on a machine the operator trusts.
- The device can't check that a share belongs to the key it is imported for. A wrong one gives partial signatures that don't combine.
- One fee recipient for all keys, where an operator may want one per key. A way to disable automatic signing, and flash wear levelling.
- While the device waits for a press, it signs nothing else. An exit left 17 and 21 s on the screen [cost two keys their sync committee messages](#the-sync-committee-an-exit-and-the-lock) of two slots each time. A question is now answered no after a minute without a press, so a forgotten one holds the duties back for about five slots. On the chip, an exit left on the screen was answered no after 62.4 s, [above](#linux-power-cuts-and-a-reinstall).
- A proposal waits for its two signatures, and for whatever the device is signing when they are asked. On the chip the signed block was back 1.92 to 3.49 s into its slot, and at 3.88 and 3.89 s [with two keys in the sync committee](#the-sync-committee-an-exit-and-the-lock): a tenth of a second before its committee votes, where one more signature in front of it would have made it late. Later in that run it happened nine times, at slots 2944, 3845, 3933, 4547, 5557, 5920, 6450, 6829 and 7511: the reveal and the block waited 1.95 to 1.98 s in all behind two sync selection proofs asked as the slot began, and the block was back 3.97 to 4.04 s into its slot. Each stayed on the chain, and the next block after the first carried 19 votes for it, but both keys' sync committee messages of those slots missed the next aggregate. In the first five, the ones looked at closely, every sync committee message of the slot named the parent, and the next block's sync aggregate had none of the 512 seats. The daemon now serves a proposal before the requests waiting with it, and that alone is not enough. The client asks for the block once it has the reveal, a fraction of a second later, and in between the device would start the next request waiting: at slot 5557 the second proof began 30 ms after the reveal was back, and the block waited for it, and in the emulator at the chip's pace, in the daemon's order, a sync selection proof came between the reveal and the block in each of [ten proposals](#the-rest-in-the-emulator). So after a reveal the device now waits up to two seconds for the block, and signs only votes and sync committee messages meanwhile: in that hour run again, nothing was signed between a reveal and its block, and seven of the ten blocks were back 1.87 to 1.94 s into their slots, about a second earlier. That has run in the emulator, and on the chip [under Gloas](#gloas), where no other request came between a reveal and its block, so the wait was not put to the test. The RANDAO reveal depends only on the epoch, so the daemon now [signs it ahead](#the-daemon), when the device is idle. That has run in the emulator only, not on the chip.

An operator would install the app by hand. It is not in Ledger's catalogue, which requires an audit by one of Ledger's partners.

## Build and test

With [ledger-app-dev-tools](https://github.com/LedgerHQ/ledger-app-builder):

```sh
make BOLOS_SDK=$NANOSP_SDK TEST_BUILD=1
sh tests/fetch.sh
pip install -r tests/requirements.txt
cargo build --release --manifest-path daemon/Cargo.toml
DAEMON=daemon/target/release/validator-signer-daemon python3 tests/run.py
python3 tests/spec.py --fetch
python3 tests/spec.py
```

Without `TEST_BUILD=1` the test commands don't exist. `tests/spec.py --fetch` downloads the two archives of consensus-specs vectors, 1.4 GB, checks their SHA-256 and keeps the cases it runs. `sh formal/check.sh`, with Java, checks the [model of the record](formal/README.md).

On a Nano S Plus, set up with a recovery phrase made for the test, plugged in and unlocked:

```sh
pip install ledgerblue
make BOLOS_SDK=$NANOSP_SDK clean
make BOLOS_SDK=$NANOSP_SDK load
python3 tests/device.py
```

The SDK has to be the one of the device's OS: branch `API_LEVEL_27` of [ledger-secure-sdk](https://github.com/LedgerHQ/ledger-secure-sdk) for OS 1.7.0. `make load` hands the release build to `ledgerblue.loadApp`, with the arguments the [run on a device](#on-a-nano-s-plus) used, and the device asks before it takes an app that Ledger did not sign. `tests/device.py` needs the app open on the device.

Built three times from one commit, from an archive in two folders of different names a minute apart and from a git clone, the release build came out the same byte for byte, with the SDK v27.4.1 and clang 18.1.3. `bin/app.elf` names the SDK's tag and commit, and `bin/app.sha256` holds the hash that `ledgerblue.loadApp` shows when it loads the app: that hash can be compared with anyone's build of the same commit, made with the same SDK commit and compiler.

**Releases.** `tools/release.sh` makes the release build the way a release is made: on Ubuntu 24.04, with the compilers that `tools/release-deps.sh` installs at exact versions, the Python packages of `tools/build-requirements.txt` checked against their hashes, and ledger-secure-sdk fetched at the commit of v27.4.1. It checks each version before it builds, and prints the hashes. On 2026-12-13 it was run in a fresh Ubuntu 24.04.5 under chroot, in a folder of another name, with the SDK fetched to another path: `bin/app.hex` came out the same byte for byte as the usual build, and so did the hash `22dd317b…` that ledgerblue had shown when it loaded the app on the device that evening. The app has changed since, with [a checksum over the key states](THREAT-MODEL.md#a-write-cut-by-a-power-loss): its release build gives the hash `89e9883e…`, by the script and the usual way alike, and has not been loaded on a device.

A tag `v*` runs `.github/workflows/release.yml`. It makes the same build in the image `ubuntu:24.04`, pinned by its digest, and the daemon for Linux, as a static binary, and for Windows, with Rust 1.100.1. Each file gets a signed provenance through GitHub's [artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds) (Sigstore): `gh attestation verify FILE --repo KHADEVS/ledger-validator-signer` checks that the file was built by that workflow from that tag. The release is left as a draft, with the files and their SHA-256, for a person to read and publish. No tag has been pushed yet, so the workflow has not run; the CI runs the same build on every push. The provenance says where a file was built, and trusts GitHub's machines for it: a rebuild with `tools/release.sh` does not.

The CI's other jobs use ledger-app-dev-tools pinned by its digest, and every action is pinned by its commit. The daemon's crates are pinned to exact versions in `Cargo.toml`, as in `Cargo.lock`, and every build uses `--locked`.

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
| `35` | start a derived key, as new or from a floor (asked on the device) | key 4, then for a floor: flags 1 (1: has voted, 2: has proposed), source 8, target 8, block slot 8, genesis_validators_root 32. A floor without a flag, with a value its flag does not cover, or of another network than the one enabled, is refused |
| `36` | export a derived key's record, and stop the key (asked on the device) | key 4. Answer: key 4, validator key 48, genesis_validators_root 32, flags 1 (1: has voted, 2: has proposed), source 8, target 8, block slot 8, tag 32 |
| `37` | import a record exported under the same recovery phrase, and start the key (asked on the device) | the answer of `36`, unchanged |
| `38` | payload timeliness vote (Gloas) | header, beacon_block_root 32, slot 8, payload_present 1, blob_data_available 1 (each 0 or 1) |
| `39` | execution payload envelope (Gloas), of a payload the validator built itself | header, payload root 32, execution requests root 32, builder_index 8 (`BUILDER_INDEX_SELF_BUILD` only), beacon_block_root 32, parent_beacon_block_root 32 |
| `3A` | proposer preferences (Gloas), for the approved fee recipient and gas limit | header, dependent_root 32, proposal_slot 8, validator_index 8, fee recipient 20, gas limit 8 |
| `3B` | deposit of the key's own public key (asked on the device) | header with the genesis fork version, withdrawal_credentials 32, amount 8 (Gwei) |

A key index from 32 to 35 names the slot of an imported share, and is used like any other key.

Errors: `B101` slashable, `B102` network not enabled, `B103` unknown key or empty slot, or a key already started, `B104` busy, `B105` a duty the app refuses as written: in parts that do not hold together, a boolean that is neither 0 nor 1, the envelope of another builder's payload, or a deposit whose credentials or genesis fork version the device refuses, `B106` not the approved fee recipient or gas limit, `B107` a share that does not decrypt or that the device can't hold, or a record whose tag is not the device's, or a floor that does not hold together, `B108` a derived key not started on this install, `B109` a key stopped by the export of its record, `B10A` a key whose record can't be read (it signs no vote and no block), `B10B` a question left a minute on the screen without an answer, answered no.

## Licence

[Apache-2.0](LICENSE). Built on Ledger's [app-btec](https://github.com/LedgerHQ/app-btec), see [NOTICE](NOTICE).
