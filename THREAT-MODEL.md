# Threat model

A first version, for the prototype. It says what the design is meant to hold against, what it trusts, and where it does not hold yet.

## What is protected

1. **The validator key.** It never leaves the secure element in any form.
2. **The absence of a slashable signature.** For each key: no two blocks at one slot, no double vote, no surround vote.
3. **Where the rewards go.** The fee recipient in a builder registration and, since Gloas, in a proposer's preferences.
4. **The validator's life.** A voluntary exit is not signed without a person.

Liveness is not protected, and neither is what the validator votes for or what its blocks hold. An attacker on the host can always stop the validator from signing, have it vote for a head of their choosing, or have it propose a block of their making, one that pays them included. None of it can be slashed.

## The attacker

Has full control of the host: root, the daemon, the validator client, the USB link, the clock, and every file on disk. Can send any command to the device, in any order, as fast as the device answers, and can replay old ones. Can restart the host and the device, and cut the power at any moment.

Does not have the device in hand, and does not know its PIN.

## How each property is kept

| Property | Mechanism | Tested by |
| --- | --- | --- |
| The key stays inside | Derived in the secure element (EIP-2333) and kept in its memory while the app runs, or imported as a share. No command returns either. | no test can show an absence; see the command list |
| A share arrives intact and unseen | Sealed to a key made in the device (ECDH on P-256, HKDF-SHA256, AES-256-GCM), with the slot, the share's number, the validator's key and its starting point authenticated. The screen shows them and asks. | import tests: 16 ways to tamper, reject, what the screen shows |
| | The device shows a check of its import key, to compare with the one shown where the share is sealed. | import key test |
| A share's record can't go back | Its record starts where the import says. The same share again keeps the higher of the two; the same share in another slot is refused. | import tests |
| A device can't sign alone | A device holds one share of a key: another share of a key it holds is refused in any other slot than that key's. A new split's share goes into the slot of the old one. | import tests |
| A derived key's record crosses an update | On an install, a derived key signs nothing until a press starts it, as new or from a floor shown on the screen, or its record is imported. The export stops the key before the record leaves, and carries a tag keyed from the seed. The app takes back only its own export, and never lowers the record it holds. | record tests: an update, another recovery phrase, 7 ways to tamper; floor tests |
| No slashable signature | The device parses the duty and computes the signing root. There is no command that signs a given root. | `a root given by the host is never signed` |
| | The record is checked and written to flash before the signature is made. | EIP-3076 interchange tests, 38 cases |
| | A record has two copies, each with a counter and a checksum, each on a flash page of its own. A write goes over the older copy, so a write cut short can spoil only that one. With no copy left to read, a key signs no vote and no block. | power cut tests, on the damage Ledger's SDK describes; no power was cut on a chip |
| | The record lives in the device's flash. The host has no command to lower or erase it in a release build. | `--release` test |
| | Every other duty is signed under a domain the device sets, different from the block and attestation domains. | API examples, per duty |
| | The network is fixed by a choice made on the device's screen. A duty for another network is refused. | enabling tests |
| Fee recipient | Set with a press, shown in full. A registration for another one is refused, and so are a proposer's preferences. The key in the registration is the device's own. | registration tests, Gloas tests |
| Exit | Asked on the screen every time, with the validator index and the epoch. | exit tests |
| With 2-of-3 | Any two pairs of shares have one in common. Its record refuses the second, conflicting duty. Each share has its own record, and nothing is handed over between devices. | import tests, three devices behind the combiner with a takeover by another pair, and the replacement of a device with four |

## Replacing a device

Device C of a set A, B, C gives way to a new device D. A share must live on one device: with the same share on two, two pairs no longer have a device in common. So the key is split again, and the order matters:

1. A takes its new share, then B, each in the slot of its old one. Each keeps its record, and its screen shows it under "Not before".
2. Once both have their new shares, C's share combines with nothing, wherever C is. Until then it still does: a host that reaches C can have it sign with whichever of A and B still holds its old share.
3. D takes its share last. Its starting point is the higher of what A's and B's screens showed, for the source, the target and the slot.

A signature of the old split took two of A, B and C, so A or B made it and has it in its record, and what was signed between the two presses was signed by B. D starts above all of it. C is not needed, so the same steps serve when C is lost or dead. The validator keeps signing with A and B from the second press on.

Two shortcuts are not safe:

- **Giving D its share before A and B both have theirs.** B and C sign a vote on the old split, then A and D sign another for the same target on the new one, and no device has seen both. Reported by Zealynx; the test suite runs it and gets the double vote.
- **Starting D from the present epoch and slot.** A host can have had two devices sign a vote ahead of the clock.

The device refuses a starting point sent without its flags. With no starting point at all, the screen says "nothing signed yet".

## Updating a single device

A new version of the app, or an update of the OS, empties the app's memory. The record is gone, and a key derived from the seed is the same as before. For a 2-of-3 set, the updated device is a replaced one and the steps above apply. For a single device with a derived key, the record has to leave the device and come back:

1. **Export.** The operator asks for the key's record (`--export-record`) and approves on the device. The key stops before the record leaves: from that press on, the app signs nothing with it, also after a restart. The screen shows the record, which is the last source and target and the last block slot. The operator notes it. The daemon writes the export as the device gave it, and the same record as an EIP-3076 file.
2. **Update.** The new app starts empty, and signs nothing with a derived key: it can't tell a new key from one that has signed.
3. **Import.** The operator gives the export back (`--import-record`) and approves on the device. The screen shows the record the key will start from. It has to be the one noted at step 1.

The export carries an HMAC keyed from the seed at `m/12381/3600/i/1`, a path no validator key uses. The new app finds that key again, so it takes an export only if it was made under the same recovery phrase, for the same key and the same network, and if nothing in it was changed. A key that is really new is started with a press instead, and the screen says that nothing was signed.

Why the key stops: while the device keeps signing, a copy of its record held by the host is an older record a moment later, and giving it back is a rollback. Once the key has stopped, the copy is the last word of that install. EIP-3076 asks the same of any export. The design is Zealynx's.

**When the export is lost**, the key is started from a floor: the last source and target and the last block slot, and the screen shows the record the key will start from. The key then refuses what it would refuse had it signed those itself. The daemon reads a floor from an EIP-3076 file (`--start-key KEY --from FILE`), the highest source, target and block slot the file holds for the key: the file it wrote at step 1, or the one of a signer that held the key before. The floor names its network, and the app refuses one of another network than the one enabled: what a key signed on one network says nothing of another. The note taken at step 1 is the same record. A beacon explorer is the other place to read one, with less in it: it shows the votes and blocks the chain included, not a vote that was signed and never included. A floor carries no tag, because it can only raise the record. One set too high keeps the key from signing until the chain is past it, and the app keeps the higher of the floor and the record it holds. The floor is Zealynx's too.

What it does not cover:

- **An older export, after an update.** The operator exports, updates, imports, signs for a month, then exports and updates again. The host can now give back the first export. Its tag is good, and the new app has no memory left to know that a later one exists. Only the person can see it: the import screen shows an older record than the one noted at the last export. The test suite runs this and gets a vote signed twice. On the install that made it, an older export changes nothing: the app keeps the higher of the two records.
- **A press that says "new" for a key that is not, or a floor below what the key signed.** The record then starts empty, or too low. Same person, same screen.
- **A second device with the same recovery phrase** takes the export too. This is the phrase's weakness, listed below.
- **Shares.** A slot has no export: its device is replaced, with the steps above.

## A write cut by a power loss

The attacker can cut the power at any moment, so also in the middle of a write to flash. The chip writes its flash a page at a time, 512 bytes on a Nano S Plus ([PAGE_SIZE](https://github.com/LedgerHQ/ledger-secure-sdk/blob/API_LEVEL_26/target/nanos2/script.ld#L32) in the SDK). Ledger's own SDK says what a write that is interrupted can leave: a mix of old and new bytes, and damage to the other values of the same page ([nvm.rs](https://github.com/LedgerHQ/ledger-device-rust-sdk/blob/3524ed78047d717e9bfd5d93f1287d580281704b/ledger_device_sdk/src/nvm.rs#L139-L143)). The storage is laid out for that:

- **Each copy of a record has a page to itself.** A record has two copies, and a write goes over the older one. If it is cut, the page it was on may be unreadable, and the latest copy is on another page: the record is the one before the write. Nothing was signed, since the signature comes after the write.
- **The settings, the import key, the states of the derived keys, the mark that a key has started and each share have a page each**, so a cut during an approval can't reach a record, and a cut during a signature can't reach a share.
- **A copy counts only with its checksum.** A key that has a copy it can't read, and no valid one, signs no vote and no block (`B10A`). It is not taken for a new key, which would sign again what it has signed. It still signs the duties that need no record, and an exit.
- **A page of settings or of key states that can't be read stops the signing.** The states of the derived keys carry one checksum over them all, as a copy of a record does: a page of states left erased, half written or random reads as no derived key started, and no key gives an export. The network has to be enabled again, a derived key started again, each with a press, and the keys go on from their records.
- **The screen says when the keys need their records back.** The checksum alone can't tell a page of states spoiled by a cut from the page of a new install, all zeros, whose checksum does not match either. So the first time the app writes over a page of states that reads, which then holds a started key, it first writes a mark on a page of its own, and never writes that page again. Once that mark is there, a page of states that does not read is a cut, and the first screen says "Keys need their records back" in place of "is ready". It does until the page is written again, at the next start or import: the app can't tell which other keys had started, and the daemon answers each request for one of them that the key is not started. A first write of the page of states, cut short, loses no started key and leaves the usual screen. A cut in the write of the mark itself leaves the page of states as it was, and the next write of that page writes the mark again. In commit `4b8c9a3` the mark came before the first write of the page, so a cut between the two made a new install say that its keys need their records back; the [model](#a-model-of-the-record) now checks that the screen says it exactly when it is true. Asked by Zealynx; tested on the emulator, not on the chip.

A key with no copy left comes back only through an approval on the screen. A slot takes its share again, from the starting point the screen shows, as a new device does. A derived key takes its record back from an export; if it has none, it signs no vote and no block on this install. One case of it is a cut during the very first write of a key: the app can't tell it from a record that was lost, and does not guess.

What it does not cover:

- **The chip.** This is the damage Ledger describes, applied to the emulator's saved flash. No power was cut on a device during a write, and the code that writes the flash is closed.
- **The latest copy lost in another way than by a cut write**, a worn page for instance. The app then reads the copy before it, one record behind, and can't tell.
- **A cut in the middle of the import of a share.** The import takes several writes, and the slot is empty in between. If the slot held the same key before, its old record is not kept: the next import starts from the point it gives, which the screen shows.
- **The page of the settings has no checksum.** Erased, it reads as a network not enabled. Other damage could leave it enabled with a spoiled network root, which no request names, so that nothing is signed, or with a spoiled fee recipient, which no request matches, so that registrations and preferences are refused until a person approves one again.

## A model of the record

[formal/Record.tla](formal/Record.tla) writes in TLA+ what the app does with the record and the state of a derived key: the two copies, how they are read and written, the vote and block rules, a start as new or from a floor, an export, an import, and an update that empties the app's memory. A power cut can stop any write: a copy is then left blank or unreadable, and the page of key states reads as no key started. The host may ask for any vote or block, any number of times, in any order, which also stands for a host whose clock is wrong. The person keeps to the steps above: a key started as new has signed nothing beyond what this install's record holds, a floor is at or above what the key signed, after an update the last export comes back, and a key started on an install is exported again before the next update. [formal/check.sh](formal/check.sh) runs the model checker TLC 1.7.4 on it, in CI too.

- With votes up to epoch 2, blocks at slot 0, three writes per install and one update, TLC went through 3,993,056 distinct states; the whole of `check.sh` took 13 minutes on four cores, beside other jobs. No two slashable messages were signed: no double vote, no surround vote, no two blocks for one slot. A key that signs always had a record above everything it had ever signed, and the copy read was always the last one written whole. With blocks at slots 0 and 1 as well ([`Record-long.cfg`](formal/Record-long.cfg), run by hand, not in CI), it went through 17,062,305 distinct states in 1 h 19 min, with the same result.
- In each of six planted faults it finds two slashable messages: a vote refused only below the recorded target, no check of the source, the signature before the write, one copy written over, the first valid copy read instead of the latest, and a duty signed on a key's byte without the check of the page of states. In the last, the model keeps the byte a cut write leaves, any value, and the check that then fails, and lets the duties alone skip the check. TLC's shortest run is six states: a cut leaves a key never started reading as signing, it signs a vote from an empty record, and after an update a second cut does the same for another vote at that target.
- The first screen says that the keys need their records back exactly when it is true: once the page of states has held a started key on this install and no longer reads, and never on a new install or after a first write of that page cut short. In each of four faults planted in the mark, TLC finds a screen that says something untrue: the mark before any first write of the page, as in commit `4b8c9a3`, where a cut right after the mark makes a new install say so; the mark after the page; the mark on the page of states itself, where the cut that spoils the page can take it; and the warning on the page's check alone.
- It found two slashable messages in the app as it was until commit `24883a8`, with no more damage than an erased byte. A key signs a vote and is exported, and the app is updated. A write of the page of key states for another key is cut, and leaves this key's byte erased, which was no state of the app's. The app then gave an export of this key: the empty record of the new install, newer than the right export. Brought back as the last export, it started the key from nothing, and the key signed its vote again. Since then the states carry a checksum, so that page reads as no key started, and only a key that signs or is stopped gives an export. Such a key signs nothing and gives no export, the daemon answers each request for it that the key is not started, and the first screen says that the keys need their records back. A person brings it back on the screen: by importing its last export, or by starting it, from a floor or as new, from the record the install still holds; a cut write of the page of states leaves the record's own pages as they were. The same checksum closes a case this document had listed as not covered: random bytes in that page could read as a started key.

What it does not cover: one key, where a device holds many (they share only the page of states, which the model cuts at any time); the shares and their import; the chip, whose cut writes are taken to leave a page as it was, blank or unreadable, with a checksum that always catches it (it is 32 bits); anything past the bounds; and the person, whose steps are assumed, not checked.

## What the design trusts

- **Ledger's operating system and the chip's firmware**, which are closed. They isolate the app, derive the key, do the BLS arithmetic and store the flash. A write that is cut must spoil no other page than the ones it was writing.
- **The person who presses the buttons**, to read the network, the fee recipient and the exit they approve.
- **The build.** An operator installs the app by hand, so they must check that the binary is the one the source gives. With the same SDK commit and compiler the release build is reproducible: one commit built from an archive in two folders of different names a minute apart, and from a git clone, with the SDK v27.4.1 and clang 18.1.3, gave the same `app.hex` byte for byte, and nothing in the sources or the SDK writes the date, the time or the folder into it. `tools/release.sh` checks that toolchain, package by package, and builds; in a fresh Ubuntu 24.04 it gave the same `app.hex` as the build loaded on the device. A release, made by a workflow from a tag, carries each file's SHA-256 and a signed provenance (GitHub's artifact attestations), which says which workflow built the file from which commit. That provenance trusts GitHub's machines; a rebuild trusts only the toolchain, and it is the check to make. No release has been made yet.
- **The recovery phrase.** A key derived from it can be restored on a second device, and two devices with the same key and separate records can sign a slashable pair. Threshold shares avoid this, as long as each share lives on one device.
- **The machine where a key is split.** The whole key is there once, in clear, and so are the shares before they are sealed. It should be offline and wiped afterwards. A key generation between the devices would remove it; it is not written.
- **The person who imports a share**, to compare the check of the import key, and to read the validator's key and the starting point on the screen. A starting point set too early lets the device sign again what the validator signed elsewhere. When a device is replaced, the same person follows the order of the steps.
- **The person who updates a single device**, to note the record on the export screen and compare it with the import screen, to start as new only a key that is new, and to give no floor below what the key signed.

## What does not hold yet

- **The fork version comes from the host.** A wrong one gives a signature that is valid on no real fork, so it cannot be used to slash. A version of another network with the same `genesis_validators_root` would be a problem; none exists to my knowledge. For an exit the daemon sends Capella's version, under which the chain checks every exit since Deneb ([EIP-7044](https://eips.ethereum.org/EIPS/eip-7044)), and not the one of the request: validator clients don't agree on what they put there. The device signs with what it is sent, so a daemon that lies gets an exit the chain refuses.
- **The validator index of an exit is not checked against the key.** The device cannot know which index its key has. The person reads it on the screen.
- **Sync committee messages sign a root the host gives**, under the sync committee domain. That is the duty itself: the message is a block root. It is not slashable. Neither is a payload timeliness vote of Gloas, whose block root and two booleans are the host's to choose too.
- **What a block holds is the host's.** The device signs a block's header, over the root of a body the host builds, and since Gloas the envelope of its payload, over the roots of the payload and its requests, which the daemon computes. The fee recipient that a block pays is in there: a host can have the device propose a block that pays another address. It can't have it sign two blocks at one slot, and an envelope is not slashable. The device signs an envelope only as the builder of its own payload, so the key can't be used for another builder's.
- **The device can't tell a share from any other number.** A share that does not belong to the key gives partial signatures that don't combine. The combiner finds it when the request carries its signing root; without it, the validator client is the one to reject the signature.
- **A slot can be given to another key.** The first key's record goes with it, and importing that key again later starts from what the new import says. It takes two presses on the device.
- **The combiner and the daemons speak plain HTTP.** They hold no secret and can't make a device sign a root of their choice, but anyone on that network can ask for signatures of valid duties. They belong on a private network.
- **A daemon or a combiner that lies** can do what a compromised host does with a single device, and no more: stop the signing, have the devices vote for a head of its choice, or have them propose a block of its making. It can't get a key, a slashable pair, an exit without a press, or a registration or preferences for another fee recipient.
- **Replacing a device is done by hand.** The steps are [above](#replacing-a-device), and the test suite runs them with four devices. No tool enforces their order yet, and the whole key is needed for the new split.
- **An update empties the device.** A new version of the app starts from an empty flash, and so does the app after an OS update, which installs every app again ([Ledger's documentation](https://developers.ledger.com/docs/device-app/explanation/memory/persistent-storage): the storage is filled from the app's file when it is loaded). The record, the shares and the import key go with it. A device of a 2-of-3 set is then a replaced one, and the same steps apply, one device at a time, while the two others sign. A key derived on the device takes its record across with an export, [above](#updating-a-single-device); an older export given back after the update is the case the device can't see. Ledger's wallet can save an app's storage before an OS update and put it back. The record is not kept there: that copy is taken while the app still signs, so it comes back as a rollback.
- **The device runs unlocked.** A locked Ledger answers no command: the SDK refuses them before the app sees them. So the device's automatic PIN lock has to be off while it signs, as for Tezos bakers. Whoever reaches the device can then press its buttons: approve an exit, a setting or an export the host asks for, or close the app. They can't read a key. The PIN protects a device that is switched off, not one that signs. Locking the device when the app is closed is not written.
- **Flash wear.** Every attestation writes one record, on one of the two pages of its key in turn. The number of writes the chip takes has not been measured.
- **A device that waits for a press signs nothing else**, so a host can stall a validator by asking for an exit or any other approval. This costs liveness only.
- **A power cut on the chip.** The storage is laid out for the damage Ledger's SDK describes, and the tests apply that damage to the emulator's flash ([above](#a-write-cut-by-a-power-loss)). No power was cut on a device.
- **No audit.**
