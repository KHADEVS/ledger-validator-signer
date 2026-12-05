# Threat model

A first version, for the prototype. It says what the design is meant to hold against, what it trusts, and where it does not hold yet.

## What is protected

1. **The validator key.** It never leaves the secure element in any form.
2. **The absence of a slashable signature.** For each key: no two blocks at one slot, no double vote, no surround vote.
3. **Where the rewards go.** The fee recipient in a builder registration.
4. **The validator's life.** A voluntary exit is not signed without a person.

Liveness is not protected, and neither is the choice of what to vote for. An attacker on the host can always stop the validator from signing, or have it vote for a head of their choosing. Neither can be slashed.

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
| A derived key's record crosses an update | On an install, a derived key signs nothing until a press starts it as new or its record is imported. The export stops the key before the record leaves, and carries a tag keyed from the seed. The app takes back only its own export, and never lowers the record it holds. | record tests: an update, another recovery phrase, 7 ways to tamper |
| No slashable signature | The device parses the duty and computes the signing root. There is no command that signs a given root. | `a root given by the host is never signed` |
| | The record is checked and written to flash before the signature is made. | EIP-3076 interchange tests, 38 cases |
| | Two records alternate per key, with a counter and a checksum. A write cut short leaves the older one valid. | restart test (a power cut during the write is not tested) |
| | The record lives in the device's flash. The host has no command to lower or erase it in a release build. | `--release` test |
| | Every other duty is signed under a domain the device sets, different from the block and attestation domains. | API examples, per duty |
| | The network is fixed by a choice made on the device's screen. A duty for another network is refused. | enabling tests |
| Fee recipient | Set with a press, shown in full. A registration for another one is refused. The key in the registration is the device's own. | registration tests |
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

1. **Export.** The operator asks for the key's record and approves on the device. The key stops before the record leaves: from that press on, the app signs nothing with it, also after a restart. The screen shows the record, which is the last source and target and the last block slot. The operator notes it.
2. **Update.** The new app starts empty, and signs nothing with a derived key: it can't tell a new key from one that has signed.
3. **Import.** The operator gives the export back and approves on the device. The screen shows the record the key will start from. It has to be the one noted at step 1.

The export carries an HMAC keyed from the seed at `m/12381/3600/i/1`, a path no validator key uses. The new app finds that key again, so it takes an export only if it was made under the same recovery phrase, for the same key and the same network, and if nothing in it was changed. A key that is really new is started with a press instead, and the screen says that nothing was signed.

Why the key stops: while the device keeps signing, a copy of its record held by the host is an older record a moment later, and giving it back is a rollback. Once the key has stopped, the copy is the last word of that install. EIP-3076 asks the same of any export. The design is Zealynx's.

What it does not cover:

- **An older export, after an update.** The operator exports, updates, imports, signs for a month, then exports and updates again. The host can now give back the first export. Its tag is good, and the new app has no memory left to know that a later one exists. Only the person can see it: the import screen shows an older record than the one noted at the last export. The test suite runs this and gets a vote signed twice. On the install that made it, an older export changes nothing: the app keeps the higher of the two records.
- **A press that says "new" for a key that is not.** The record then starts empty. Same person, same screen.
- **A second device with the same recovery phrase** takes the export too. This is the phrase's weakness, listed below.
- **Shares.** A slot has no export: its device is replaced, with the steps above.

## What the design trusts

- **Ledger's operating system and the chip's firmware**, which are closed. They isolate the app, derive the key, do the BLS arithmetic and store the flash.
- **The person who presses the buttons**, to read the network, the fee recipient and the exit they approve.
- **The build.** An operator installs the app by hand, so they must check that the binary is the one the source gives. Builds are meant to be reproducible; this is not set up yet.
- **The recovery phrase.** A key derived from it can be restored on a second device, and two devices with the same key and separate records can sign a slashable pair. Threshold shares avoid this, as long as each share lives on one device.
- **The machine where a key is split.** The whole key is there once, in clear, and so are the shares before they are sealed. It should be offline and wiped afterwards. A key generation between the devices would remove it; it is not written.
- **The person who imports a share**, to compare the check of the import key, and to read the validator's key and the starting point on the screen. A starting point set too early lets the device sign again what the validator signed elsewhere. When a device is replaced, the same person follows the order of the steps.
- **The person who updates a single device**, to note the record on the export screen and compare it with the import screen, and to start as new only a key that is new.

## What does not hold yet

- **The fork version comes from the host.** A wrong one gives a signature that is valid on no real fork, so it cannot be used to slash. A version of another network with the same `genesis_validators_root` would be a problem; none exists to my knowledge.
- **The validator index of an exit is not checked against the key.** The device cannot know which index its key has. The person reads it on the screen.
- **Sync committee messages sign a root the host gives**, under the sync committee domain. That is the duty itself: the message is a block root. It is not slashable.
- **The device can't tell a share from any other number.** A share that does not belong to the key gives partial signatures that don't combine. The combiner finds it when the request carries its signing root; without it, the validator client is the one to reject the signature.
- **A slot can be given to another key.** The first key's record goes with it, and importing that key again later starts from what the new import says. It takes two presses on the device.
- **The combiner and the daemons speak plain HTTP.** They hold no secret and can't make a device sign a root of their choice, but anyone on that network can ask for signatures of valid duties. They belong on a private network.
- **A daemon or a combiner that lies** can do what a compromised host does with a single device, and no more: stop the signing, or have the devices vote for a head of its choice. It can't get a key, a slashable pair, an exit without a press or another fee recipient.
- **Replacing a device is done by hand.** The steps are [above](#replacing-a-device), and the test suite runs them with four devices. No tool enforces their order yet, and the whole key is needed for the new split.
- **A device takes a second share of a key it already holds**, in another slot, when the share's number differs. It would then keep both, each with its own record, and two shares sign alone. The test suite uses this to stand for three devices. A device that stays must take its new share in the slot of the old one; refusing the other case is not written.
- **An update empties the device.** A new version of the app starts from an empty flash, and so does the app after an OS update, which installs every app again ([Ledger's documentation](https://developers.ledger.com/docs/device-app/explanation/memory/persistent-storage): the storage is filled from the app's file when it is loaded). The record, the shares and the import key go with it. A device of a 2-of-3 set is then a replaced one, and the same steps apply, one device at a time, while the two others sign. A key derived on the device takes its record across with an export, [above](#updating-a-single-device); an older export given back after the update is the case the device can't see. Ledger's wallet can save an app's storage before an OS update and put it back. The record is not kept there: that copy is taken while the app still signs, so it comes back as a rollback.
- **The device runs unlocked.** A locked Ledger answers no command: the SDK refuses them before the app sees them. So the device's automatic PIN lock has to be off while it signs, as for Tezos bakers. Whoever reaches the device can then press its buttons: approve an exit, a setting or an export the host asks for, or close the app. They can't read a key. The PIN protects a device that is switched off, not one that signs. Locking the device when the app is closed is not written.
- **Flash wear.** Every attestation writes one record. The number of writes the chip takes has not been measured.
- **A device that waits for a press signs nothing else**, so a host can stall a validator by asking for an exit or any other approval. This costs liveness only.
- **Power cut during a record write** is handled by design and not tested.
- **No audit.**
