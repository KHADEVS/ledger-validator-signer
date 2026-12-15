//! Serves the Ethereum remote-signing API and passes each duty to the device.
//!
//! The daemon holds no key and decides nothing. It turns the JSON of a request into the fields
//! the device asks for; the device computes the signing root, keeps the slashing record and
//! signs or refuses. A daemon that lies gets a signature over what it sent, never over a root
//! of its choice.
//!
//! A key can also be held as shares, one per device. Each device's daemon then gives a partial
//! signature, and a daemon started with `--combine` asks them all and answers the validator
//! client with the key's signature once enough of them have signed.

mod combine;
mod device;
mod http;
mod record;
mod ssz;
mod usb;

use device::Device;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The device numbers the slots of imported shares after its own keys.
const FIRST_SLOT: u32 = 32;
const SLOTS: u32 = 4;
/// An exit waits for a press on each device.
const WAIT: Duration = Duration::from_secs(150);
/// The largest request read. Since Gloas an envelope carries a whole execution payload: a block's
/// transactions can run to megabytes, and twice that written in hex.
const BODY_LIMIT: usize = 64 << 20;
/// How long the device is kept for the next request of a proposal. A client asks for the block once
/// it has the RANDAO reveal, and since Gloas for the payload's envelope once it has the block: the
/// next request comes a fraction of a second later, and a selection proof started in between
/// would hold it back as long as a signature takes. Meanwhile the device signs only the votes and
/// sync committee messages, which can't wait either; the rest waits at most this long.
const HOLD: Duration = Duration::from_secs(2);
/// How long the device has to be left idle before it signs a RANDAO reveal ahead. The duties of a
/// slot come in bursts, at its start and when its votes and aggregates are due, and a reveal
/// signed ahead holds the device for as long as any signature: it is signed in a lull.
const IDLE: Duration = Duration::from_millis(1500);
/// While nothing waits for the device, how often the OS is asked whether the app is open: once it
/// was closed or the device unplugged, every key is derived again before a duty needs it.
const WARM_POLL: Duration = Duration::from_secs(1);
/// How long a request of rank `LATER` or more waits before the device takes it. Requests come in
/// bursts: in a rehearsal with three clients, twice a selection proof for a slot more than 60
/// slots ahead came in the same millisecond as the RANDAO reveal of a block. The device took the
/// proof, and the block waited as long as a signature takes. Now the reveal goes first.
const SETTLE: Duration = Duration::from_millis(50);
/// The first rank of the requests that are not due in the slot under way.
const LATER: u8 = 4;
/// Capella's fork version on the networks the device shows by name: Mainnet, Hoodi and Sepolia,
/// by genesis_validators_root.
const CAPELLA: [(&str, [u8; 4]); 3] = [
    (
        "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
        [0x03, 0x00, 0x00, 0x00],
    ),
    (
        "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
        [0x40, 0x00, 0x09, 0x10],
    ),
    (
        "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
        [0x90, 0x00, 0x00, 0x72],
    ),
];
/// Electra's, Fulu's and Gloas's fork versions on the same networks.
const SINCE_ELECTRA: [(&str, [[u8; 4]; 3]); 3] = [
    (
        "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
        [[0x05, 0, 0, 0], [0x06, 0, 0, 0], [0x07, 0, 0, 0]],
    ),
    (
        "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
        [
            [0x60, 0x00, 0x09, 0x10],
            [0x70, 0x00, 0x09, 0x10],
            [0x80, 0x00, 0x09, 0x10],
        ],
    ),
    (
        "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
        [
            [0x90, 0x00, 0x00, 0x74],
            [0x90, 0x00, 0x00, 0x75],
            [0x90, 0x00, 0x00, 0x76],
        ],
    ),
];

struct Config {
    /// `usb`, or the address of the emulator's port.
    device: String,
    listen: String,
    keys: u32,
    /// For builder registrations, whose requests carry no fork data.
    genesis: Option<([u8; 4], [u8; 32])>,
    /// Capella's fork version, for exits on a network that is not one of the three known ones.
    capella: Option<[u8; 4]>,
    /// Gloas's fork version on such a network, for the aggregates that name no fork.
    gloas: Option<[u8; 4]>,
    /// Addresses of the daemons that each hold a share. With them, this one holds no device.
    combine: Vec<String>,
    threshold: usize,
    /// What an operator does with a derived key's record, in place of serving.
    task: Option<Task>,
    /// Whether the RANDAO reveals of the keys' current and next epochs are signed ahead.
    randao_ahead: bool,
}

/// One press on the device each, with no daemon holding it.
enum Task {
    /// The key's record leaves the device, which stops the key: written as an EIP-3076 file for
    /// another signer, and as the device's own export, which it takes back after an update.
    Export { key: u32, to: String },
    /// The device's own export, back: the key starts again from its record.
    Import { from: String },
    /// The key starts from the floor an EIP-3076 file gives it, or as new, having signed nothing.
    Start { key: u32, from: Option<String> },
    /// Automatic signing, for the network of this genesis_validators_root: the device names the
    /// network, or shows its root in full.
    Enable { root: [u8; 32] },
}

enum Failure {
    /// 400: the request is malformed, or asks for something this signer does not sign.
    Bad(String),
    /// 404: the key is not one of the device's.
    UnknownKey,
    /// 412: the device's slashing record refuses the duty.
    Slashable,
    /// 403: the person at the device chose Reject. It is not a fault of the signer: a client that
    /// asks again after a 500, as Nimbus's does, would put the question back on the screen.
    Rejected,
    /// 403 too: nobody answered the question on the device within a minute, and the app answered
    /// no. Asked again, it would block the device for another minute.
    Unanswered,
    /// 500: the device refused for another reason, or did not answer.
    Device(String),
}
use Failure::*;

type Res<T> = Result<T, Failure>;

fn bad<T>(why: impl Into<String>) -> Res<T> {
    Err(Bad(why.into()))
}

fn bytes(v: &Value, what: &str) -> Res<Vec<u8>> {
    let text = v.as_str().ok_or_else(|| Bad(format!("{what}: missing")))?;
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| Bad(format!("{what}: not hex")))?;
    hex::decode(digits).map_err(|_| Bad(format!("{what}: not hex")))
}

fn sized<const N: usize>(v: &Value, what: &str) -> Res<[u8; N]> {
    bytes(v, what)?
        .try_into()
        .map_err(|_| Bad(format!("{what}: {N} bytes expected")))
}

/// Integers are decimal strings in the API.
fn number(v: &Value, what: &str) -> Res<u64> {
    match v {
        Value::String(s) => s.parse().map_err(|_| Bad(format!("{what}: not a number"))),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| Bad(format!("{what}: not a number"))),
        _ => bad(format!("{what}: missing")),
    }
}

fn le(v: &Value, what: &str) -> Res<[u8; 8]> {
    Ok(number(v, what)?.to_le_bytes())
}

fn boolean(v: &Value, what: &str) -> Res<u8> {
    match v {
        Value::Bool(b) => Ok(u8::from(*b)),
        Value::String(s) if s == "true" || s == "false" => Ok(u8::from(s == "true")),
        _ => bad(format!("{what}: not a boolean")),
    }
}

/// The request's own fields: inside `data` when the API wraps them with the fork's name.
fn unwrapped(outer: &Value) -> &Value {
    if outer["data"].is_null() {
        outer
    } else {
        &outer["data"]
    }
}

/// The duties that Gloas added. A later fork may change what they hold, so a fork this daemon does
/// not know is refused, as for an aggregate.
fn gloas_only(outer: &Value, what: &str) -> Res<()> {
    match outer["version"].as_str() {
        None => Ok(()),
        Some(v) if v.eq_ignore_ascii_case("GLOAS") => Ok(()),
        Some(v) => bad(format!(
            "{what}.version: {v} is not a fork this signer knows"
        )),
    }
}

/// key | fork version at `epoch` | genesis_validators_root
fn header(key: u32, request: &Value, epoch: u64) -> Res<Vec<u8>> {
    let info = &request["fork_info"];
    let fork = &info["fork"];
    let name = if epoch >= number(&fork["epoch"], "fork epoch")? {
        "current"
    } else {
        "previous"
    };
    // Both spellings appear in the specification's examples.
    let version = match &fork[format!("{name}_version")] {
        Value::Null => &fork[format!("{name}Version")],
        v => v,
    };
    let mut out = key.to_be_bytes().to_vec();
    out.extend(sized::<4>(version, "fork version")?);
    out.extend(sized::<32>(
        &info["genesis_validators_root"],
        "genesis_validators_root",
    )?);
    Ok(out)
}

/// slot | index | beacon_block_root | source | target, as the device reads it.
fn attestation_data(a: &Value) -> Res<Vec<u8>> {
    let mut out = le(&a["slot"], "slot")?.to_vec();
    out.extend(le(&a["index"], "index")?);
    out.extend(sized::<32>(&a["beacon_block_root"], "beacon_block_root")?);
    for side in ["source", "target"] {
        out.extend(le(&a[side]["epoch"], "epoch")?);
        out.extend(sized::<32>(&a[side]["root"], "root")?);
    }
    Ok(out)
}

fn ask(device: &mut Device, ins: u8, data: &[u8]) -> Res<Vec<u8>> {
    match device.send(ins, data) {
        Ok((answer, device::OK)) => Ok(answer),
        Ok((_, device::SLASHABLE)) => Err(Slashable),
        Ok((_, device::NOT_ENABLED)) => {
            Err(Device("this network is not enabled on the device".into()))
        }
        Ok((_, device::SETTING)) => {
            bad("the device has approved another fee recipient or gas limit")
        }
        Ok((_, device::DENIED)) => Err(Rejected),
        Ok((_, device::UNANSWERED)) => Err(Unanswered),
        Ok((_, device::LOCKED)) => Err(Device("the device is locked: enter its PIN".into())),
        Ok((_, device::NOT_STARTED)) => Err(Device(
            "this key was not started on the device: start it as new or from a floor, or import its record".into(),
        )),
        Ok((_, device::STOPPED)) => Err(Device(
            "this key is stopped: its record was exported, and it signs again once imported".into(),
        )),
        Ok((_, device::UNREADABLE)) => Err(Device(
            "the device can't read the record of this key: it signs no vote and no block".into(),
        )),
        Ok((_, device::BAD_DUTY)) => bad("the device refuses the duty as written"),
        Ok((_, status)) => Err(Device(format!("the device answered {status:04X}"))),
        Err(e) => Err(Device(e.to_string())),
    }
}

/// Answers that the device gives the same every time, and may give again: selection proofs and
/// RANDAO reveals. Each depends on the key and on what is signed alone, and the device keeps no
/// record of it. A client that gave up waiting for one and asks again, as Vero does with a whole
/// batch of selection proofs when one of them is late, gets it from here when its turn comes, and
/// the device stays free for the duties.
#[derive(Default)]
struct Kept {
    /// The command and its data, which name the key, the network, the fork and what is signed.
    answers: HashMap<(u8, Vec<u8>), Vec<u8>>,
    /// The order they were kept in: the oldest is forgotten first.
    order: VecDeque<(u8, Vec<u8>)>,
}

/// How many answers are kept, in under two megabytes: the selection proofs of 32 keys for over a
/// hundred epochs, or of 4 keys that sit in every subcommittee of the sync committee for nearly
/// eight.
const KEPT: usize = 4096;

impl Kept {
    /// Whether the device's answer to the command is here.
    fn has(&self, ins: u8, data: &[u8]) -> bool {
        self.answers.contains_key(&(ins, data.to_vec()))
    }

    /// The device's answer to the command, from here if it was given before, else from `device`.
    /// A refusal is not kept.
    fn answer(
        &mut self,
        ins: u8,
        data: &[u8],
        device: impl FnOnce() -> Res<Vec<u8>>,
    ) -> Res<Vec<u8>> {
        let key = (ins, data.to_vec());
        if let Some(answer) = self.answers.get(&key) {
            return Ok(answer.clone());
        }
        let answer = device()?;
        if self.order.len() >= KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.answers.remove(&oldest);
            }
        }
        self.answers.insert(key.clone(), answer.clone());
        self.order.push_back(key);
        Ok(answer)
    }
}

/// The answers kept, shared by the thread that receives requests and the one that keeps the device.
fn lock(kept: &Mutex<Kept>) -> std::sync::MutexGuard<'_, Kept> {
    kept.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `ask`, for a command whose answer is kept. The answers stay open to the thread that receives
/// requests while the device signs.
fn ask_kept(device: &mut Device, kept: &Mutex<Kept>, ins: u8, data: &[u8]) -> Res<Vec<u8>> {
    if let Some(answer) = lock(kept).answers.get(&(ins, data.to_vec())) {
        return Ok(answer.clone());
    }
    let answer = ask(device, ins, data)?;
    lock(kept).answer(ins, data, || Ok(answer))
}

/// The command and its data for a request whose answer is kept: a selection proof or a RANDAO
/// reveal. None for any other request.
fn kept_duty(kind: &str, key: u32, r: &Value) -> Option<Res<(u8, Vec<u8>)>> {
    let (ins, data) = match kind {
        "AGGREGATION_SLOT" => (device::AGGREGATION_SLOT, slot_duty(key, r)),
        "RANDAO_REVEAL" => (device::RANDAO, randao_duty(key, r)),
        "SYNC_COMMITTEE_SELECTION_PROOF" => (device::SYNC_SELECTION, selection_duty(key, r)),
        _ => return None,
    };
    Some(data.map(|data| (ins, data)))
}

/// What the device signs for an aggregation slot proof: the header and the slot.
fn slot_duty(key: u32, r: &Value) -> Res<Vec<u8>> {
    let slot = &r["aggregation_slot"]["slot"];
    let mut duty = header(key, r, number(slot, "slot")? / 32)?;
    duty.extend(le(slot, "slot")?);
    Ok(duty)
}

/// What the device signs for a sync committee selection proof: the header, the slot and the
/// subcommittee.
fn selection_duty(key: u32, r: &Value) -> Res<Vec<u8>> {
    let m = &r["sync_aggregator_selection_data"];
    let mut duty = header(key, r, number(&m["slot"], "slot")? / 32)?;
    duty.extend(le(&m["slot"], "slot")?);
    duty.extend(le(&m["subcommittee_index"], "subcommittee_index")?);
    Ok(duty)
}

/// What the device signs for a RANDAO reveal: the header and the epoch.
fn randao_duty(key: u32, r: &Value) -> Res<Vec<u8>> {
    let epoch = &r["randao_reveal"]["epoch"];
    let mut duty = header(key, r, number(epoch, "epoch")?)?;
    duty.extend(le(epoch, "epoch")?);
    Ok(duty)
}

/// The epoch a request names when it is the key's current one: a vote's target, a sync committee
/// message's slot, a block's slot, a reveal's epoch. Selection proofs are asked epochs ahead, and
/// the rest follows one of these.
fn current_epoch(kind: &str, r: &Value) -> Option<u64> {
    match kind {
        "ATTESTATION" => number(&r["attestation"]["target"]["epoch"], "").ok(),
        "SYNC_COMMITTEE_MESSAGE" => number(&r["sync_committee_message"]["slot"], "")
            .ok()
            .map(|slot| slot / 32),
        "BLOCK_V2" => number(&r["beacon_block"]["block_header"]["slot"], "")
            .ok()
            .map(|slot| slot / 32),
        "RANDAO_REVEAL" => number(&r["randao_reveal"]["epoch"], "").ok(),
        _ => None,
    }
}

/// RANDAO reveals to sign before they are asked for. A reveal depends only on the key and the
/// epoch, and the device keeps no record of it, so one signed ahead and kept is the very one the
/// client gets when it proposes: the proposal is then a single signature on the device, the
/// block. Gloas leaves a block 3 s, and a reveal, the node's wait for a builder's bid and a block,
/// a second of the chip each for the two signatures, run past that as soon as the device is busy
/// when the slot begins. A request that names a key's current epoch puts the reveals of that
/// epoch and the next in line, under the fork version its `fork_info` gives for each. They are
/// signed one at a time, when the device has been idle for `IDLE`. A reveal of an epoch after a
/// fork the request did not know of is signed under the old version, and is then not used.
#[derive(Default)]
struct Ahead {
    /// What the device signs for each reveal, by epoch and the device's number for the key.
    due: BTreeMap<(u64, u32), Vec<u8>>,
}

/// The most reveals in line: the current and next epoch of every key and share.
const AHEAD: usize = 2 * (FIRST_SLOT + SLOTS) as usize;

impl Ahead {
    /// Puts in line the reveals a request for the key in `slot` points to, unless they are kept.
    fn note(&mut self, slot: u32, kind: &str, r: &Value, kept: &Kept) {
        let Some(epoch) = current_epoch(kind, r) else {
            return;
        };
        // The reveals of the key's past epochs are of no more use.
        self.due.retain(|&(e, s), _| s != slot || e >= epoch);
        for e in [epoch, epoch.saturating_add(1)] {
            let request =
                json!({ "fork_info": r["fork_info"], "randao_reveal": { "epoch": e.to_string() } });
            if let Ok(duty) = randao_duty(slot, &request) {
                if !kept.has(device::RANDAO, &duty) {
                    self.due.entry((e, slot)).or_insert(duty);
                }
            }
        }
        while self.due.len() > AHEAD {
            self.due.pop_last();
        }
    }

    /// Whether a reveal is in line that is not kept already.
    fn waiting(&self, kept: &Kept) -> bool {
        self.due
            .values()
            .any(|duty| !kept.has(device::RANDAO, duty))
    }

    /// The next reveal to sign, of the earliest epoch, with its epoch and the device's number for
    /// the key, leaving out those kept since.
    fn take(&mut self, kept: &Kept) -> Option<((u64, u32), Vec<u8>)> {
        while let Some((at, duty)) = self.due.pop_first() {
            if !kept.has(device::RANDAO, &duty) {
                return Some((at, duty));
            }
        }
        None
    }
}

/// The fork version an exit is signed with. Since Deneb the chain checks every exit under
/// Capella's version, whatever the fork of the day (EIP-7044). Some validator clients put that
/// version in the request and others send the fork of the day and leave the rule to the signer,
/// so it is never read from the request.
fn exit_version(config: &Config, root: &[u8; 32]) -> Res<[u8; 4]> {
    let root = hex::encode(root);
    if let Some((_, version)) = CAPELLA.iter().find(|(known, _)| *known == root) {
        return Ok(*version);
    }
    config.capella.ok_or_else(|| {
        Bad("an exit is signed with Capella's fork version (EIP-7044): \
             on this network, give it with --capella-fork-version"
            .into())
    })
}

/// The network a deposit is for, by its genesis fork version: the genesis_validators_root the
/// device checks against the network it is enabled for. The deposit's domain uses only the
/// version. Mainnet, Hoodi and Sepolia are known; another network is the one given with
/// --genesis-fork-version and --genesis-validators-root.
fn deposit_network(config: &Config, version: [u8; 4]) -> Res<[u8; 32]> {
    const GENESIS: [(&str, [u8; 4]); 3] = [
        (CAPELLA[0].0, [0x00, 0x00, 0x00, 0x00]),
        (CAPELLA[1].0, [0x10, 0x00, 0x09, 0x10]),
        (CAPELLA[2].0, [0x90, 0x00, 0x00, 0x69]),
    ];
    if let Some((_, root)) = config.genesis.filter(|(given, _)| *given == version) {
        return Ok(root);
    }
    match GENESIS.iter().find(|(_, genesis)| *genesis == version) {
        Some((root, _)) => Ok(hex::decode(root)
            .expect("hex")
            .try_into()
            .expect("32 bytes")),
        None => bad(format!(
            "a deposit under genesis fork version 0x{}: on this network, give \
             --genesis-fork-version and --genesis-validators-root",
            hex::encode(version)
        )),
    }
}

/// How the device lays out and hashes an aggregate: 0 before Electra, 1 from Electra, 3 from
/// Gloas. The layout of an attestation changed in Electra, and its hashing in Gloas. Lodestar
/// names the fork in the request in capitals, Nimbus in small letters. Lighthouse names none: its
/// aggregate is read by its shape, and only the layout since Electra has `committee_bits`. Nothing
/// in that shape tells Gloas from Electra: the fork version the aggregate is signed under does,
/// see `since_electra`.
/// A fork this daemon does not know is refused: hashed another fork's way, the aggregate would get
/// a signature the chain rejects, and not every client sends the signing root to check it against.
fn aggregate_kind(
    config: &Config,
    version: Option<&str>,
    aggregate: &Value,
    fork: [u8; 4],
    network: &[u8],
) -> Res<u8> {
    let Some(version) = version else {
        if aggregate["committee_bits"].is_null() {
            return Ok(0);
        }
        return since_electra(config, fork, network);
    };
    match version.to_ascii_uppercase().as_str() {
        "GLOAS" => Ok(3),
        "ELECTRA" | "FULU" => Ok(1),
        "PHASE0" | "ALTAIR" | "BELLATRIX" | "CAPELLA" | "DENEB" => Ok(0),
        _ => bad(format!(
            "aggregate_and_proof.version: {version} is not a fork this signer knows"
        )),
    }
}

/// The layout of an aggregate that names no fork and has the shape of Electra's: Electra's, or
/// Gloas's when it is signed under Gloas's fork version. On the three networks the device shows by
/// name the versions are known, and a version that is none of Electra's, Fulu's and Gloas's is
/// refused. On another network Gloas's version is given with --gloas-fork-version; without it,
/// such an aggregate is hashed Electra's way.
fn since_electra(config: &Config, fork: [u8; 4], network: &[u8]) -> Res<u8> {
    let network = hex::encode(network);
    if let Some((_, [electra, fulu, gloas])) =
        SINCE_ELECTRA.iter().find(|(known, _)| *known == network)
    {
        return if fork == *gloas {
            Ok(3)
        } else if fork == *electra || fork == *fulu {
            Ok(1)
        } else {
            bad(format!(
                "an aggregate that names no fork, under fork version 0x{}: \
                 not a fork this signer knows on this network",
                hex::encode(fork)
            ))
        };
    }
    Ok(if config.gloas == Some(fork) { 3 } else { 1 })
}

fn sign(
    device: &mut Device,
    kept: &Mutex<Kept>,
    config: &Config,
    key: u32,
    public_key: &[u8],
    r: &Value,
) -> Res<Vec<u8>> {
    let kind = r["type"].as_str().unwrap_or("");
    if let Some(duty) = kept_duty(kind, key, r) {
        let (ins, data) = duty?;
        return ask_kept(device, kept, ins, &data);
    }
    match kind {
        "ATTESTATION" => {
            let a = &r["attestation"];
            let mut duty = header(key, r, number(&a["target"]["epoch"], "target epoch")?)?;
            duty.extend(attestation_data(a)?);
            ask(device, device::ATTESTATION, &duty)
        }
        "BLOCK_V2" => {
            let h = &r["beacon_block"]["block_header"];
            if h.is_null() {
                return bad("only block headers are signed: send beacon_block.block_header");
            }
            let mut duty = header(key, r, number(&h["slot"], "slot")? / 32)?;
            duty.extend(le(&h["slot"], "slot")?);
            duty.extend(le(&h["proposer_index"], "proposer_index")?);
            for field in ["parent_root", "state_root", "body_root"] {
                duty.extend(sized::<32>(&h[field], field)?);
            }
            ask(device, device::BLOCK, &duty)
        }
        "SYNC_COMMITTEE_MESSAGE" => {
            let m = &r["sync_committee_message"];
            let mut duty = header(key, r, number(&m["slot"], "slot")? / 32)?;
            duty.extend(sized::<32>(&m["beacon_block_root"], "beacon_block_root")?);
            ask(device, device::SYNC_MESSAGE, &duty)
        }
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF" => {
            let m = &r["contribution_and_proof"];
            let c = &m["contribution"];
            let mut bits = bytes(&c["aggregation_bits"], "aggregation_bits")?;
            if bits.len() > 16 {
                return bad("aggregation_bits: at most 16 bytes");
            }
            bits.resize(16, 0);
            let mut start = header(key, r, number(&c["slot"], "slot")? / 32)?;
            start.push(2);
            start.extend(le(&m["aggregator_index"], "aggregator_index")?);
            start.extend(le(&c["slot"], "slot")?);
            start.extend(sized::<32>(&c["beacon_block_root"], "beacon_block_root")?);
            start.extend(le(&c["subcommittee_index"], "subcommittee_index")?);
            start.extend(bits);
            ask(device, device::BEGIN, &start)?;
            let mut end = sized::<96>(&c["signature"], "signature")?.to_vec();
            end.extend(sized::<96>(&m["selection_proof"], "selection_proof")?);
            ask(device, device::END, &end)
        }
        "AGGREGATE_AND_PROOF" | "AGGREGATE_AND_PROOF_V2" => {
            let outer = &r["aggregate_and_proof"];
            let m = unwrapped(outer);
            let aggregate = &m["aggregate"];
            let bits = bytes(&aggregate["aggregation_bits"], "aggregation_bits")?;
            let mut start = header(key, r, number(&aggregate["data"]["slot"], "slot")? / 32)?;
            let fork = [start[4], start[5], start[6], start[7]];
            let kind = aggregate_kind(
                config,
                outer["version"].as_str(),
                aggregate,
                fork,
                &start[8..40],
            )?;
            start.push(kind);
            start.extend(le(&m["aggregator_index"], "aggregator_index")?);
            start.extend(attestation_data(&aggregate["data"])?);
            start.extend((bits.len() as u32).to_be_bytes());
            if kind != 0 {
                start.extend(sized::<8>(&aggregate["committee_bits"], "committee_bits")?);
            } else {
                start.extend([0u8; 8]);
            }
            ask(device, device::BEGIN, &start)?;
            for part in bits.chunks(255) {
                ask(device, device::BITS, part)?;
            }
            let mut end = sized::<96>(&aggregate["signature"], "signature")?.to_vec();
            end.extend(sized::<96>(&m["selection_proof"], "selection_proof")?);
            ask(device, device::END, &end)
        }
        // The device shows the validator and the epoch, and waits for a press.
        "VOLUNTARY_EXIT" => {
            let m = &r["voluntary_exit"];
            let root = sized::<32>(
                &r["fork_info"]["genesis_validators_root"],
                "genesis_validators_root",
            )?;
            let mut duty = key.to_be_bytes().to_vec();
            duty.extend(exit_version(config, &root)?);
            duty.extend(root);
            duty.extend(le(&m["epoch"], "epoch")?);
            duty.extend(le(&m["validator_index"], "validator_index")?);
            ask(device, device::EXIT, &duty)
        }
        // A deposit, shown on the device and approved there: its withdrawal credentials decide who
        // can withdraw the validator's balance. The device puts its own key in the message.
        "DEPOSIT" => {
            let m = &r["deposit"];
            if bytes(&m["pubkey"], "pubkey")? != public_key {
                return bad("pubkey: not the key that is asked to sign");
            }
            let version = sized::<4>(&m["genesis_fork_version"], "genesis_fork_version")?;
            let mut duty = key.to_be_bytes().to_vec();
            duty.extend(version);
            duty.extend(deposit_network(config, version)?);
            duty.extend(sized::<32>(
                &m["withdrawal_credentials"],
                "withdrawal_credentials",
            )?);
            duty.extend(le(&m["amount"], "amount")?);
            ask(device, device::DEPOSIT, &duty)
        }
        "VALIDATOR_REGISTRATION" => {
            let Some((version, root)) = config.genesis else {
                return bad(
                    "registrations need --genesis-fork-version and --genesis-validators-root",
                );
            };
            let m = &r["validator_registration"];
            if bytes(&m["pubkey"], "pubkey")? != public_key {
                return bad("pubkey: not the key that is asked to sign");
            }
            let mut duty = key.to_be_bytes().to_vec();
            duty.extend(version);
            duty.extend(root);
            duty.extend(sized::<20>(&m["fee_recipient"], "fee_recipient")?);
            duty.extend(le(&m["gas_limit"], "gas_limit")?);
            duty.extend(le(&m["timestamp"], "timestamp")?);
            ask(device, device::REGISTRATION, &duty)
        }
        // Gloas: a vote of the payload timeliness committee.
        "PAYLOAD_ATTESTATION_MESSAGE" => {
            let outer = &r["payload_attestation_message"];
            gloas_only(outer, "payload_attestation_message")?;
            let m = unwrapped(outer);
            let mut duty = header(key, r, number(&m["slot"], "slot")? / 32)?;
            duty.extend(sized::<32>(&m["beacon_block_root"], "beacon_block_root")?);
            duty.extend(le(&m["slot"], "slot")?);
            duty.push(boolean(&m["payload_present"], "payload_present")?);
            duty.push(boolean(&m["blob_data_available"], "blob_data_available")?);
            ask(device, device::PAYLOAD_ATTESTATION, &duty)
        }
        // Gloas: the envelope of a payload the validator built itself. The device takes the
        // payload and the execution requests as their roots, as it takes a block's body.
        "EXECUTION_PAYLOAD_ENVELOPE" => {
            let outer = &r["execution_payload_envelope"];
            gloas_only(outer, "execution_payload_envelope")?;
            let e = unwrapped(outer);
            if number(&e["builder_index"], "builder_index")? != u64::MAX {
                return bad("builder_index: a validator signs only a payload it built itself");
            }
            let payload = &e["payload"];
            let slot = number(&payload["slot_number"], "slot_number")?;
            let mut duty = header(key, r, slot / 32)?;
            duty.extend(ssz::payload_root(payload)?);
            duty.extend(ssz::requests_root(&e["execution_requests"])?);
            duty.extend(le(&e["builder_index"], "builder_index")?);
            duty.extend(sized::<32>(&e["beacon_block_root"], "beacon_block_root")?);
            duty.extend(sized::<32>(
                &e["parent_beacon_block_root"],
                "parent_beacon_block_root",
            )?);
            ask(device, device::ENVELOPE, &duty)
        }
        // Gloas: a proposer's fee recipient and gas limit for a slot, for builders. The device
        // signs them only as it approved them.
        "PROPOSER_PREFERENCES" => {
            let outer = &r["proposer_preferences"];
            gloas_only(outer, "proposer_preferences")?;
            let p = unwrapped(outer);
            let slot = &p["proposal_slot"];
            let mut duty = header(key, r, number(slot, "proposal_slot")? / 32)?;
            duty.extend(sized::<32>(&p["dependent_root"], "dependent_root")?);
            duty.extend(le(slot, "proposal_slot")?);
            duty.extend(le(&p["validator_index"], "validator_index")?);
            duty.extend(sized::<20>(&p["fee_recipient"], "fee_recipient")?);
            duty.extend(le(&p["target_gas_limit"], "target_gas_limit")?);
            ask(device, device::PREFERENCES, &duty)
        }
        other => bad(format!("{other}: not signed by this device")),
    }
}

/// A signing request's body: its JSON, and its text as it came.
fn read(body: &[u8]) -> Res<(Value, &str)> {
    let text = std::str::from_utf8(body).map_err(|_| Bad("a body that is not UTF-8".into()))?;
    let parsed = serde_json::from_str(text).map_err(|e| Bad(format!("not JSON: {e}")))?;
    Ok((parsed, text))
}

/// The key a signing request is for, from the end of its path.
fn wanted_key(id: &str) -> Res<Vec<u8>> {
    hex::decode(id.trim_start_matches("0x")).map_err(|_| UnknownKey)
}

/// Answers a signing request: the signature, as JSON if the client asked for it, or why not.
fn reply(request: http::Request, outcome: Res<Vec<u8>>) {
    let (status, json, body) = match outcome {
        Ok(signature) if request.wants_json => {
            let body = json!({ "signature": format!("0x{}", hex::encode(signature)) });
            (200, true, body.to_string())
        }
        Ok(signature) => (200, false, format!("0x{}", hex::encode(signature))),
        Err(Bad(why)) => (400, false, why),
        Err(UnknownKey) => (404, false, "unknown public key".into()),
        Err(Slashable) => (412, false, "refused by the device's slashing record".into()),
        Err(Rejected) => (403, false, "rejected on the device".into()),
        Err(Unanswered) => (
            403,
            false,
            "not answered on the device within a minute".into(),
        ),
        Err(Device(why)) => (500, false, why),
    };
    request.respond(status, json, body);
}

/// The order in which waiting requests go to the device, lowest first, and in the order they came
/// within a rank. A proposal comes first: it is worth more than anything else a validator signs,
/// and its RANDAO reveal, block and payload envelope are asked one after the other, never
/// together. Then what is due early in the slot, the votes, before what is due later, the
/// aggregates and the payload timeliness votes, and what is due later still, the selection proofs
/// computed ahead. A sync committee selection proof for the slot under way comes before the
/// aggregates: `rank_in` gives it `NOW`. An exit or a deposit comes last: each waits for a press
/// and holds up all the rest.
fn rank(kind: &str) -> u8 {
    match kind {
        "RANDAO_REVEAL" | "BLOCK" | "BLOCK_V2" | "EXECUTION_PAYLOAD_ENVELOPE" => 0,
        "ATTESTATION" | "SYNC_COMMITTEE_MESSAGE" => 1,
        "AGGREGATE_AND_PROOF"
        | "AGGREGATE_AND_PROOF_V2"
        | "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF"
        | "PAYLOAD_ATTESTATION_MESSAGE" => 3,
        "AGGREGATION_SLOT" | "SYNC_COMMITTEE_SELECTION_PROOF" => 4,
        "VALIDATOR_REGISTRATION" | "PROPOSER_PREFERENCES" => 5,
        "VOLUNTARY_EXIT" | "DEPOSIT" => 7,
        _ => 6,
    }
}

/// The rank of a sync committee selection proof for the slot under way.
const NOW: u8 = 2;

/// `rank`, for a request that came when `latest` was the latest slot named by a request made in
/// its slot. Lodestar's client asks for the sync committee selection proof of a slot as the slot
/// begins, and sends the slot's message only once it has it: that proof is due as early as the
/// message. Ranked with the other selection proofs, it waited behind the votes, the aggregates and
/// the payload timeliness votes, and the message missed the contributions. A proof for the slot
/// after `latest` counts as the slot under way, which may have begun with no request yet; one for
/// a later slot was asked ahead. The proof still goes after the votes and sync committee messages,
/// which do not wait for it, and it is not served while the device waits for a block.
fn rank_in(kind: &str, r: &Value, latest: Option<u64>) -> u8 {
    if kind == "SYNC_COMMITTEE_SELECTION_PROOF" {
        let slot = number(&r["sync_aggregator_selection_data"]["slot"], "").ok();
        if let (Some(slot), Some(latest)) = (slot, latest) {
            if slot <= latest.saturating_add(1) {
                return NOW;
            }
        }
    }
    rank(kind)
}

/// The slot a request is made in: that of a vote, a sync committee message, a block or a payload
/// timeliness vote. A selection proof is asked ahead, and an aggregate later in its slot.
fn made_in(kind: &str, r: &Value) -> Option<u64> {
    let slot = match kind {
        "ATTESTATION" => &r["attestation"]["slot"],
        "SYNC_COMMITTEE_MESSAGE" => &r["sync_committee_message"]["slot"],
        "BLOCK_V2" => &r["beacon_block"]["block_header"]["slot"],
        "PAYLOAD_ATTESTATION_MESSAGE" => &unwrapped(&r["payload_attestation_message"])["slot"],
        _ => return None,
    };
    number(slot, "").ok()
}

/// A signing request waiting for the device.
struct Waiting {
    rank: u8,
    /// Its place in the order the requests came.
    number: u64,
    kind: String,
    /// The device's number for the key, or for the share.
    slot: u32,
    key: Vec<u8>,
    parsed: Value,
    request: http::Request,
    /// When it came.
    came: Instant,
}

/// The requests waiting for the device, and a signal for each one added.
#[derive(Default)]
struct Queue {
    waiting: Mutex<Vec<Waiting>>,
    added: Condvar,
    /// Until when the device is kept for a proposal whose RANDAO reveal was answered without it,
    /// from the answers kept: only votes and sync committee messages go before the block.
    held: Mutex<Option<Instant>>,
}

impl Queue {
    fn add(&self, waiting: Waiting) {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(waiting);
        self.added.notify_one();
    }

    /// Keeps the device for a proposal's next request until `until`, or until it comes.
    fn hold(&self, until: Instant) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(until);
        self.added.notify_all();
    }

    /// Whether the device is kept for a proposal, and until when.
    fn holding(&self) -> Option<Instant> {
        let held = *self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.filter(|until| *until > Instant::now())
    }

    /// The first waiting request of rank `most` or lower, or of rank 1 or lower while the device
    /// is kept for a proposal; the proposal's request ends the hold. One of rank `LATER` or more
    /// goes once it has waited `SETTLE`. With none, when to look again: when the hold ends or a
    /// request has waited long enough.
    fn take(&self, list: &mut Vec<Waiting>, most: u8) -> Result<Waiting, Option<Instant>> {
        let held = self.holding();
        let most = if held.is_some() { most.min(1) } else { most };
        let now = Instant::now();
        let first = (0..list.len())
            .filter(|&at| list[at].rank <= most)
            .filter(|&at| list[at].rank < LATER || now >= list[at].came + SETTLE)
            .min_by_key(|&at| (list[at].rank, list[at].number));
        match first {
            Some(first) => {
                let next = list.remove(first);
                if next.rank == 0 {
                    *self.held.lock().unwrap_or_else(PoisonError::into_inner) = None;
                }
                Ok(next)
            }
            None => {
                let settled = list
                    .iter()
                    .filter(|w| w.rank <= most)
                    .map(|w| w.came + SETTLE)
                    .min();
                Err(held.into_iter().chain(settled).min())
            }
        }
    }

    /// The request to serve next, once there is one: the order the loop of `serve` takes them in,
    /// through `next_before`, for the tests.
    #[cfg(test)]
    fn next(&self) -> Waiting {
        let mut list = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match self.take(&mut list, u8::MAX) {
                Ok(next) => return next,
                Err(Some(again)) => {
                    let left = again.saturating_duration_since(Instant::now());
                    list = self
                        .added
                        .wait_timeout(list, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                Err(None) => {
                    list = self
                        .added
                        .wait(list)
                        .unwrap_or_else(PoisonError::into_inner)
                }
            }
        }
    }

    /// The request to serve next among those of rank `most` or lower, as soon as one is waiting,
    /// or none if none has come by `until`.
    fn next_before(&self, until: Instant, most: u8) -> Option<Waiting> {
        let mut list = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let again = match self.take(&mut list, most) {
                Ok(next) => return Some(next),
                Err(again) => again,
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            // A hold that ends first, or a request that has waited long enough, lets more
            // requests go: look again then.
            let left = again.map_or(left, |a| {
                left.min(a.saturating_duration_since(Instant::now()))
            });
            list = self
                .added
                .wait_timeout(list, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Whether a request is followed by another of the same proposal: the block after the RANDAO
/// reveal, and since Gloas the payload's envelope after the block.
fn proposal_goes_on(kind: &str, parsed: &Value) -> bool {
    match kind {
        "RANDAO_REVEAL" => true,
        "BLOCK_V2" => parsed["beacon_block"]["version"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("GLOAS")),
        _ => false,
    }
}

/// Which signer holds which share: the key, the signer's address, the share's number.
type Holder = (Vec<u8>, String, u8);

fn holders(config: &Config) -> Vec<Holder> {
    let mut out = Vec::new();
    for address in &config.combine {
        let url = format!("{address}/api/v1/shares");
        let Ok((200, body)) = combine::http("GET", &url, "", Duration::from_secs(10), &|| false)
        else {
            continue;
        };
        let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        for entry in list {
            if let (Ok(key), Some(share)) =
                (bytes(&entry["pubkey"], "pubkey"), entry["share"].as_u64())
            {
                out.push((key, address.clone(), share as u8));
            }
        }
    }
    out
}

/// Asks every signer that holds a share of the key, and combines enough partial signatures.
/// `left` tells whether the validator client has stopped waiting: the requests to the signers are
/// then dropped, and each signer leaves out the request if its device has not signed it yet.
fn combined(
    config: &Config,
    known: &[Holder],
    parsed: &Value,
    wanted: &[u8],
    body: &str,
    left: &(dyn Fn() -> bool + Sync),
) -> Res<Vec<u8>> {
    let key: [u8; 48] = wanted.try_into().map_err(|_| UnknownKey)?;
    let asked: Vec<&Holder> = known.iter().filter(|(k, _, _)| k == wanted).collect();
    if asked.is_empty() {
        return Err(UnknownKey);
    }
    let id = format!("0x{}", hex::encode(wanted));
    // All at once: each device signs or refuses on its own record, whatever the others do.
    let answers: Vec<std::io::Result<(u16, String)>> = std::thread::scope(|scope| {
        let waiting: Vec<_> = asked
            .iter()
            .map(|(_, address, share)| {
                let url = format!("{address}/partial/v1/eth2/sign/{id}?share={share}");
                scope.spawn(move || combine::http("POST", &url, body, WAIT, left))
            })
            .collect();
        waiting
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("the request stopped")))
            })
            .collect()
    });
    let mut parts: Vec<(u8, [u8; 96])> = Vec::new();
    let (mut refused, mut denied, mut rejected, mut other) = (0, 0, None, Vec::new());
    for ((_, address, share), answer) in asked.iter().zip(answers) {
        match answer {
            Ok((200, text)) => {
                let signature = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| sized::<96>(&v["signature"], "signature").ok());
                match signature {
                    Some(signature) => parts.push((*share, signature)),
                    None => other.push(format!("{address}: not a signature")),
                }
            }
            Ok((412, _)) => refused += 1,
            Ok((403, _)) => denied += 1,
            Ok((400, text)) => rejected = Some(text),
            Ok((status, text)) => other.push(format!("{address}: {status} {text}")),
            Err(e) => other.push(format!("{address}: {e}")),
        }
    }
    if parts.len() < config.threshold {
        if refused > 0 {
            return Err(Slashable);
        }
        if denied > 0 {
            return Err(Rejected);
        }
        if let Some(why) = rejected {
            return bad(why);
        }
        return Err(Device(format!(
            "{} partial signatures of the {} needed ({})",
            parts.len(),
            config.threshold,
            other.join("; ")
        )));
    }
    // A request may give its signing root. Nothing is signed from it here: it only tells which
    // partial signatures to leave out when one of them is wrong.
    let root = sized::<32>(&parsed["signingRoot"], "signingRoot")
        .or_else(|_| sized::<32>(&parsed["signing_root"], "signing_root"))
        .ok();
    for chosen in combine::subsets(parts.len(), config.threshold) {
        let chosen: Vec<(u8, [u8; 96])> = chosen.iter().map(|at| parts[*at]).collect();
        let Some(signature) = combine::combine(&chosen) else {
            continue;
        };
        let right = match &root {
            Some(root) => combine::verify(&key, root, &signature),
            None => true,
        };
        if right {
            return Ok(signature.to_vec());
        }
    }
    Err(Device(
        "the partial signatures do not give the key's signature".into(),
    ))
}

/// No device here: the validator client talks to this daemon, which asks the signers.
fn serve_combined(config: &Config) -> Result<(), String> {
    let requests = http::listen(&config.listen, BODY_LIMIT)
        .map_err(|e| format!("listening on {}: {e}", config.listen))?;
    let known = Mutex::new(holders(config));
    eprintln!(
        "{} signers, {} shares seen, {} needed, listening on {}",
        config.combine.len(),
        known.lock().unwrap_or_else(PoisonError::into_inner).len(),
        config.threshold,
        config.listen
    );
    let known = &known;
    std::thread::scope(|scope| {
        for request in requests {
            let get = request.method == "GET";
            if get && request.path == "/upcheck" {
                request.respond(200, false, "OK");
            } else if get && request.path == "/api/v1/eth2/publicKeys" {
                // The signers are asked again, apart from the other requests: one that is down
                // holds up only this answer.
                scope.spawn(move || {
                    let fresh = holders(config);
                    // A key is offered once enough signers hold a share of it.
                    let mut keys: Vec<&Vec<u8>> = fresh.iter().map(|(key, _, _)| key).collect();
                    keys.sort();
                    keys.dedup();
                    let list: Vec<String> = keys
                        .into_iter()
                        .filter(|key| {
                            fresh.iter().filter(|(k, _, _)| k == *key).count() >= config.threshold
                        })
                        .map(|key| format!("0x{}", hex::encode(key)))
                        .collect();
                    request.respond(200, true, json!(list).to_string());
                    *known.lock().unwrap_or_else(PoisonError::into_inner) = fresh;
                });
            } else if request.method == "POST" && request.path.starts_with("/api/v1/eth2/sign/") {
                // Each request on its own: every signer's daemon keeps its own order, and a
                // request whose client leaves is dropped there too.
                scope.spawn(move || {
                    let id = &request.path["/api/v1/eth2/sign/".len()..];
                    let outcome = read(&request.body).and_then(|(parsed, body)| {
                        let wanted = wanted_key(id)?;
                        let mut list = known.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        if !list.iter().any(|(key, _, _)| *key == wanted) {
                            list = holders(config);
                            *known.lock().unwrap_or_else(PoisonError::into_inner) = list.clone();
                        }
                        combined(config, &list, &parsed, &wanted, body, &|| request.gone())
                    });
                    if request.gone() {
                        eprintln!(
                            "{}: its client left after {} ms",
                            request.path,
                            request.arrived.elapsed().as_millis()
                        );
                    }
                    reply(request, outcome);
                });
            } else {
                request.respond(404, false, "not found");
            }
        }
    });
    Ok(())
}

/// Answers at once what the device is not needed for, and queues the signing requests for it.
fn receive(
    requests: mpsc::Receiver<http::Request>,
    kept: &Mutex<Kept>,
    keys: &[Vec<u8>],
    shares: &[(u32, u8, Vec<u8>)],
    queue: &Queue,
) {
    let mut number = 0;
    // The latest slot named by a request made in its slot.
    let mut latest: Option<u64> = None;
    for request in requests {
        let (path, query) = match request.path.split_once('?') {
            Some((path, query)) => (path.to_owned(), query.to_owned()),
            None => (request.path.clone(), String::new()),
        };
        let get = request.method == "GET";
        if get && path == "/upcheck" {
            request.respond(200, false, "OK");
        } else if get && path == "/api/v1/eth2/publicKeys" {
            // Only the keys this device signs for alone. A share gives a partial signature,
            // which no validator client can use: it has its own route below.
            let list: Vec<String> = keys
                .iter()
                .map(|k| format!("0x{}", hex::encode(k)))
                .collect();
            request.respond(200, true, json!(list).to_string());
        } else if get && path == "/api/v1/shares" {
            let list: Vec<Value> = shares
                .iter()
                .map(|(_, share, key)| json!({ "pubkey": format!("0x{}", hex::encode(key)), "share": share }))
                .collect();
            request.respond(200, true, json!(list).to_string());
        } else if request.method != "POST" {
            request.respond(404, false, "not found");
        } else {
            // The request, its key and the device's number for that key or for the share.
            let found = if let Some(id) = path.strip_prefix("/api/v1/eth2/sign/") {
                read(&request.body).and_then(|(parsed, _)| {
                    let wanted = wanted_key(id)?;
                    let key = keys.iter().position(|k| *k == wanted).ok_or(UnknownKey)?;
                    Ok((parsed, wanted, key as u32))
                })
            } else if let Some(id) = path.strip_prefix("/partial/v1/eth2/sign/") {
                let share: Option<u8> = query.strip_prefix("share=").and_then(|n| n.parse().ok());
                read(&request.body).and_then(|(parsed, _)| {
                    let wanted = wanted_key(id)?;
                    let (slot, _, _) = shares
                        .iter()
                        .find(|(_, n, key)| *key == wanted && share.is_none_or(|s| s == *n))
                        .ok_or(UnknownKey)?;
                    Ok((parsed, wanted, *slot))
                })
            } else {
                request.respond(404, false, "not found");
                continue;
            };
            match found {
                Ok((parsed, key, slot)) => {
                    number += 1;
                    let kind = parsed["type"].as_str().unwrap_or("").to_owned();
                    let rank = rank_in(&kind, &parsed, latest);
                    if let Some(slot) = made_in(&kind, &parsed) {
                        latest = latest.max(Some(slot));
                    }
                    // An answer the device gave before goes back now, without waiting for what
                    // the device is signing: a RANDAO reveal signed ahead reaches a proposal at once.
                    if let Some(Ok((ins, data))) = kept_duty(&kind, slot, &parsed) {
                        let answer = lock(kept).answers.get(&(ins, data)).cloned();
                        if let Some(answer) = answer {
                            if proposal_goes_on(&kind, &parsed) {
                                queue.hold(Instant::now() + HOLD);
                            }
                            reply(request, Ok(answer));
                            continue;
                        }
                    }
                    queue.add(Waiting {
                        rank,
                        number,
                        kind,
                        slot,
                        key,
                        parsed,
                        request,
                        came: Instant::now(),
                    });
                }
                Err(why) => reply(request, Err(why)),
            }
        }
    }
}

fn serve(config: &Config) -> Result<(), String> {
    let mut device =
        Device::connect(&config.device).map_err(|e| format!("device at {}: {e}", config.device))?;
    let mut keys = Vec::new();
    for index in 0..config.keys {
        match device.send(device::PUBLIC_KEY, &index.to_be_bytes()) {
            Ok((key, device::OK)) => keys.push(key),
            Ok((_, status)) => {
                return Err(format!(
                    "public key {index}: the device answered {status:04X}"
                ))
            }
            Err(e) => return Err(format!("public key {index}: {e}")),
        }
    }
    // The slots that hold a share: the device's number for it, the share's number, the key.
    let mut shares: Vec<(u32, u8, Vec<u8>)> = Vec::new();
    for slot in FIRST_SLOT..FIRST_SLOT + SLOTS {
        if let Ok((answer, device::OK)) = device.send(device::PUBLIC_KEY, &slot.to_be_bytes()) {
            if answer.len() == 49 {
                shares.push((slot, answer[48], answer[..48].to_vec()));
            }
        }
    }
    let requests = http::listen(&config.listen, BODY_LIMIT)
        .map_err(|e| format!("listening on {}: {e}", config.listen))?;
    eprintln!(
        "{} keys, {} shares, listening on {}",
        keys.len(),
        shares.len(),
        config.listen
    );
    let queue = Arc::new(Queue::default());
    let incoming = queue.clone();
    let kept = Arc::new(Mutex::new(Kept::default()));
    let answers = kept.clone();
    std::thread::spawn(move || receive(requests, &answers, &keys, &shares, &incoming));
    let mut ahead = Ahead::default();
    let mut warm = device::Warm::started(&device);
    // The device signs one request at a time, the first in the order of `rank` of those waiting.
    // After a RANDAO reveal or a Gloas block it is kept for the proposal's next request, until
    // that comes or for `HOLD`, and signs only votes and sync committee messages meanwhile. Left
    // idle for `IDLE`, it signs a RANDAO reveal ahead, if one is in line. A reveal kept from
    // before is answered when it comes, by the thread that receives it, which keeps the device
    // for the block the same way (`Queue::hold`).
    let mut held: Option<Instant> = None;
    loop {
        let next = match held.and_then(|until| queue.next_before(until, 1)) {
            Some(next) => next,
            None => {
                held = None;
                // Idle: every `WARM_POLL`, a step of `warm`, and once idle for `IDLE`, a RANDAO
                // reveal ahead if one is in line.
                let since = Instant::now();
                let next = loop {
                    let ahead_due = config.randao_ahead
                        && queue.holding().is_none()
                        && ahead.waiting(&lock(&kept));
                    let poll = Instant::now() + WARM_POLL;
                    let until = if ahead_due {
                        poll.min(since + IDLE)
                    } else {
                        poll
                    };
                    if let Some(next) = queue.next_before(until, u8::MAX) {
                        break Some(next);
                    }
                    if queue.holding().is_some() {
                        continue;
                    }
                    if let Some(said) = warm.step(&mut device, config.keys) {
                        eprintln!("{said}");
                        continue;
                    }
                    if ahead_due && Instant::now() >= since + IDLE {
                        // Taken in a statement of its own: the lock on `kept` ends with it, and
                        // `ask_kept` takes that lock again.
                        let taken = ahead.take(&lock(&kept));
                        if let Some(((epoch, slot), duty)) = taken {
                            // A refusal is left for the request itself to meet, with its reason.
                            let started = Instant::now();
                            let said = match ask_kept(&mut device, &kept, device::RANDAO, &duty) {
                                Ok(_) => format!("signed in {} ms", started.elapsed().as_millis()),
                                Err(Device(why)) => format!("not signed: {why}"),
                                Err(_) => "not signed".to_owned(),
                            };
                            eprintln!(
                                "key {slot}: the RANDAO reveal of epoch {epoch} ahead, {said}"
                            );
                        }
                        break None;
                    }
                };
                match next {
                    Some(next) => next,
                    None => continue,
                }
            }
        };
        if config.randao_ahead {
            ahead.note(next.slot, &next.kind, &next.parsed, &lock(&kept));
        }
        if next.rank == 0 {
            held = None;
        }
        if next.request.gone() {
            // Nobody waits for it: signed, a vote would stay in the device's record, and the same
            // vote asked again by the client would be refused.
            eprintln!(
                "{} for 0x{}: not signed, its client left after {} ms",
                next.kind,
                hex::encode(&next.key[..4]),
                next.request.arrived.elapsed().as_millis()
            );
            continue;
        }
        let goes_on = proposal_goes_on(&next.kind, &next.parsed);
        let outcome = sign(
            &mut device,
            &kept,
            config,
            next.slot,
            &next.key,
            &next.parsed,
        );
        let signed = outcome.is_ok();
        reply(next.request, outcome);
        if goes_on && signed {
            held = Some(Instant::now() + HOLD);
        }
    }
}

fn arguments() -> Result<Config, String> {
    let mut config = Config {
        device: "127.0.0.1:9999".into(),
        listen: "127.0.0.1:9000".into(),
        keys: 1,
        genesis: None,
        capella: None,
        gloas: None,
        combine: Vec::new(),
        threshold: 2,
        task: None,
        randao_ahead: true,
    };
    let (mut version, mut root) = (None, None);
    let (mut export, mut to, mut import, mut start, mut from, mut new) =
        (None, None, None, None, None, None);
    let mut enable = None;
    let derived = |name: &str, value: &str| {
        value
            .parse::<u32>()
            .ok()
            .filter(|key| *key < FIRST_SLOT)
            .ok_or(format!(
                "{name}: the number of a derived key, from 0 to {}",
                FIRST_SLOT - 1
            ))
    };
    let mut args = std::env::args().skip(1);
    while let Some(name) = args.next() {
        let value = args.next().ok_or(format!("{name}: a value is expected"))?;
        let fixed = |n: usize| {
            hex::decode(value.trim_start_matches("0x"))
                .ok()
                .filter(|b| b.len() == n)
                .ok_or(format!("{name}: {n} bytes in hex expected"))
        };
        match name.as_str() {
            "--device" => config.device = value,
            "--listen" => config.listen = value,
            "--keys" => config.keys = value.parse().map_err(|_| "--keys: a number is expected")?,
            "--combine" => {
                config.combine = value
                    .split(',')
                    .map(|address| address.trim_end_matches('/').to_owned())
                    .collect()
            }
            "--threshold" => {
                config.threshold = value
                    .parse()
                    .ok()
                    .filter(|n| *n >= 1)
                    .ok_or("--threshold: a number from 1 is expected")?
            }
            "--genesis-fork-version" => {
                version = Some(<[u8; 4]>::try_from(fixed(4)?).expect("4 bytes"))
            }
            "--genesis-validators-root" => {
                root = Some(<[u8; 32]>::try_from(fixed(32)?).expect("32 bytes"))
            }
            "--capella-fork-version" => {
                config.capella = Some(<[u8; 4]>::try_from(fixed(4)?).expect("4 bytes"))
            }
            "--gloas-fork-version" => {
                config.gloas = Some(<[u8; 4]>::try_from(fixed(4)?).expect("4 bytes"))
            }
            "--randao-ahead" => {
                config.randao_ahead = match value.as_str() {
                    "yes" => true,
                    "no" => false,
                    _ => return Err("--randao-ahead: yes or no".into()),
                }
            }
            "--export-record" => export = Some(derived(&name, &value)?),
            "--to" => to = Some(value),
            "--import-record" => import = Some(value),
            "--start-key" => start = Some(derived(&name, &value)?),
            "--from" => from = Some(value),
            "--start-new-key" => new = Some(derived(&name, &value)?),
            "--enable-network" => {
                enable = Some(<[u8; 32]>::try_from(fixed(32)?).expect("32 bytes"))
            }
            _ => return Err(format!("{name}: unknown option")),
        }
    }
    config.genesis = version.zip(root);
    let asked = [
        export.is_some(),
        import.is_some(),
        start.is_some(),
        new.is_some(),
        enable.is_some(),
    ];
    if asked.iter().filter(|x| **x).count() > 1 {
        return Err("one of --enable-network, --export-record, --import-record, --start-key and --start-new-key at a time".into());
    }
    if to.is_some() != export.is_some() {
        return Err("--export-record KEY and --to NAME go together".into());
    }
    if from.is_some() != start.is_some() {
        return Err("--start-key KEY and --from FILE go together: an EIP-3076 file. A key that never signed is started with --start-new-key".into());
    }
    if let Some(root) = enable {
        config.task = Some(Task::Enable { root });
        return Ok(config);
    }
    config.task = match (export, to, import, start, from, new) {
        (Some(key), Some(to), ..) => Some(Task::Export { key, to }),
        (_, _, Some(from), ..) => Some(Task::Import { from }),
        (_, _, _, Some(key), from, _) => Some(Task::Start { key, from }),
        (.., Some(key)) => Some(Task::Start { key, from: None }),
        _ => None,
    };
    Ok(config)
}

/// The answer to one of the record's commands, or why there is none, in an operator's words.
fn record_answer(device: &mut Device, ins: u8, data: &[u8], key: u32) -> Result<Vec<u8>, String> {
    let (answer, status) = device.send(ins, data).map_err(|e| e.to_string())?;
    let why = match status {
        device::OK => return Ok(answer),
        device::DENIED => "rejected on the device: nothing changed".into(),
        device::UNANSWERED => "not answered on the device within a minute: nothing changed".into(),
        device::LOCKED => "the device is locked: enter its PIN".into(),
        device::BUSY | device::WAITING => {
            "another question is on the device's screen: answer it first".into()
        }
        device::NOT_ENABLED if ins == device::EXPORT_RECORD => {
            "no network is enabled on the device".into()
        }
        device::NOT_ENABLED => {
            "this is for another network than the one enabled on the device, if one is".into()
        }
        device::NOT_STARTED => {
            format!("key {key} was never started on this install: it has no record to export")
        }
        device::STOPPED => format!(
            "key {key} is stopped: its record was exported, and it starts again once that export is imported (--import-record)"
        ),
        device::BAD_KEY => format!("key {key} is already started, or is not a derived key"),
        device::BAD_IMPORT if ins == device::IMPORT_RECORD => {
            "the device refuses the export: it was changed, or made under another recovery phrase"
                .into()
        }
        device::BAD_IMPORT => "the device refuses the floor".into(),
        device::UNREADABLE => format!("the device can't read the record of key {key}"),
        status => format!("the device answered {status:04X}"),
    };
    Err(why)
}

/// A network by its genesis_validators_root, as an operator knows it.
fn network_name(root: &[u8; 32]) -> String {
    let names = ["Mainnet", "Hoodi", "Sepolia"];
    let text = hex::encode(root);
    match CAPELLA.iter().position(|(known, _)| *known == text) {
        Some(i) => names[i].into(),
        None => format!("the network of genesis_validators_root 0x{text}"),
    }
}

fn record_task(config: &Config, task: &Task) -> Result<(), String> {
    let mut device =
        Device::connect(&config.device).map_err(|e| format!("device at {}: {e}", config.device))?;
    match task {
        Task::Export { key, to } => {
            let (file, own) = (format!("{to}.json"), format!("{to}.record"));
            for path in [&file, &own] {
                if std::path::Path::new(path).exists() {
                    return Err(format!(
                        "{path} exists already: give another name with --to"
                    ));
                }
            }
            eprintln!("key {key}: approve the export on the device. The key then signs nothing until its export is imported.");
            let blob = record_answer(&mut device, device::EXPORT_RECORD, &key.to_be_bytes(), *key)?;
            let export = record::read_export(&blob)?;
            // Written out first, in case a file can't be: asked again, a stopped key gives the
            // same export.
            println!("{}", hex::encode(&blob));
            let text = serde_json::to_string_pretty(&record::interchange(&export))
                .map_err(|e| e.to_string())?;
            std::fs::write(&own, hex::encode(&blob) + "\n").map_err(|e| format!("{own}: {e}"))?;
            std::fs::write(&file, text + "\n").map_err(|e| format!("{file}: {e}"))?;
            eprintln!(
                "key {key}, 0x{}, on {}: {}.\n{file}: EIP-3076, for another signer.\n{own}: for this device, after an update (--import-record).",
                hex::encode(export.pubkey),
                network_name(&export.root),
                export.floor
            );
        }
        Task::Import { from } => {
            let text = std::fs::read_to_string(from).map_err(|e| format!("{from}: {e}"))?;
            let blob = hex::decode(text.trim().trim_start_matches("0x"))
                .map_err(|_| format!("{from}: not an export written in hex"))?;
            let export = record::read_export(&blob).map_err(|e| format!("{from}: {e}"))?;
            eprintln!(
                "key {}, 0x{}, on {}: {}.\nApprove on the device if its screen shows the same, or a later record that this install holds.",
                export.key,
                hex::encode(export.pubkey),
                network_name(&export.root),
                export.floor
            );
            record_answer(&mut device, device::IMPORT_RECORD, &blob, export.key)?;
            eprintln!("key {} started from its record", export.key);
        }
        Task::Enable { root } => {
            eprintln!(
                "{}: approve on the device if its screen shows it.",
                network_name(root)
            );
            record_answer(&mut device, device::ENABLE, root, 0)?;
            eprintln!("automatic signing enabled for {}", network_name(root));
        }
        Task::Start { key, from: None } => {
            eprintln!("key {key}: approve on the device only if this key has never signed, here or in another signer.");
            record_answer(&mut device, device::START_KEY, &key.to_be_bytes(), *key)?;
            eprintln!("key {key} started as new");
        }
        Task::Start {
            key,
            from: Some(from),
        } => {
            let pubkey = record_answer(&mut device, device::PUBLIC_KEY, &key.to_be_bytes(), *key)?;
            let text = std::fs::read_to_string(from).map_err(|e| format!("{from}: {e}"))?;
            let file: Value = serde_json::from_str(&text).map_err(|e| format!("{from}: {e}"))?;
            let (floor, root) =
                record::floor(&file, &pubkey).map_err(|e| format!("{from}: {e}"))?;
            eprintln!(
                "key {key}, 0x{}, on {}: {floor}.\nApprove on the device if its screen shows the same, or a later record that this install holds.",
                hex::encode(&pubkey),
                network_name(&root)
            );
            let command = record::floor_command(*key, &floor, &root);
            record_answer(&mut device, device::START_KEY, &command, *key)?;
            eprintln!("key {key} started from the floor of {from}");
        }
    }
    Ok(())
}

/// For the tests: the roots this daemon gives the device for a Gloas payload envelope, so that
/// they can be checked against the consensus-specs vectors. FILE holds a JSON list of
/// `{"ExecutionPayload": ...}` and `{"ExecutionRequests": ...}`; each root is printed on a line.
fn ssz_roots(file: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let list: Value = serde_json::from_str(&text).map_err(|e| format!("{file}: {e}"))?;
    for item in list
        .as_array()
        .ok_or(format!("{file}: a JSON list is expected"))?
    {
        let root = if !item["ExecutionPayload"].is_null() {
            ssz::payload_root(&item["ExecutionPayload"])
        } else {
            ssz::requests_root(&item["ExecutionRequests"])
        };
        match root {
            Ok(root) => println!("0x{}", hex::encode(root)),
            Err(Bad(why)) => println!("refused: {why}"),
            Err(_) => println!("refused"),
        }
    }
    Ok(())
}

fn main() {
    let run = |config: Config| match &config.task {
        Some(task) => record_task(&config, task),
        None if config.combine.is_empty() => serve(&config),
        None => serve_combined(&config),
    };
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--list-devices" {
        match usb::list() {
            Ok(paths) if paths.is_empty() => eprintln!("no Ledger Nano S Plus is plugged in"),
            Ok(paths) => paths.iter().for_each(|path| println!("{path}")),
            Err(why) => {
                eprintln!("{why}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() == 3 && args[1] == "--ssz-roots" {
        if let Err(why) = ssz_roots(&args[2]) {
            eprintln!("{why}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(why) = arguments().and_then(run) {
        eprintln!("{why}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(capella: Option<[u8; 4]>) -> Config {
        Config {
            device: String::new(),
            listen: String::new(),
            keys: 0,
            genesis: None,
            capella,
            gloas: None,
            combine: Vec::new(),
            threshold: 2,
            task: None,
            randao_ahead: false,
        }
    }

    fn root(hex_root: &str) -> [u8; 32] {
        hex::decode(hex_root).unwrap().try_into().unwrap()
    }

    #[test]
    fn an_exit_is_signed_with_capella_s_version_on_the_known_networks() {
        for (known, version) in CAPELLA {
            let root: [u8; 32] = hex::decode(known).unwrap().try_into().unwrap();
            assert_eq!(exit_version(&config(None), &root).ok(), Some(version));
            // The option is for the other networks: here it changes nothing.
            assert_eq!(
                exit_version(&config(Some([9; 4])), &root).ok(),
                Some(version)
            );
        }
        let mainnet: [u8; 32] = hex::decode(CAPELLA[0].0).unwrap().try_into().unwrap();
        assert_eq!(
            exit_version(&config(None), &mainnet).ok(),
            Some([3, 0, 0, 0])
        );
    }

    fn electra_shape() -> Value {
        json!({ "aggregation_bits": "0x01", "committee_bits": "0x0100000000000000" })
    }

    /// An aggregate signed on Hoodi under Fulu's fork version.
    fn on_hoodi_at_fulu(version: Option<&str>, aggregate: &Value) -> Res<u8> {
        let (network, [_, fulu, _]) = SINCE_ELECTRA[1];
        aggregate_kind(&config(None), version, aggregate, fulu, &root(network))
    }

    #[test]
    fn an_aggregate_that_names_no_fork_is_read_by_its_shape() {
        let electra = electra_shape();
        let before = json!({ "aggregation_bits": "0x01" });
        assert_eq!(on_hoodi_at_fulu(None, &electra).ok(), Some(1));
        assert_eq!(on_hoodi_at_fulu(None, &before).ok(), Some(0));
        // A named fork is believed, whatever the shape.
        assert_eq!(on_hoodi_at_fulu(Some("FULU"), &electra).ok(), Some(1));
        assert_eq!(on_hoodi_at_fulu(Some("GLOAS"), &electra).ok(), Some(3));
        assert_eq!(on_hoodi_at_fulu(Some("DENEB"), &before).ok(), Some(0));
    }

    fn waiting(kind: &str, number: u64) -> Waiting {
        Waiting {
            rank: rank(kind),
            number,
            kind: kind.into(),
            slot: number as u32,
            key: vec![0; 48],
            parsed: Value::Null,
            request: http::Request::made_up(),
            came: Instant::now(),
        }
    }

    #[test]
    fn a_proposal_goes_first_then_the_votes_and_an_exit_last() {
        let queue = Queue::default();
        let kinds = [
            "VOLUNTARY_EXIT",
            "AGGREGATION_SLOT",
            "ATTESTATION",
            "AGGREGATE_AND_PROOF_V2",
            "BLOCK_V2",
            "ATTESTATION",
            "VALIDATOR_REGISTRATION",
            "SYNC_COMMITTEE_MESSAGE",
            "PAYLOAD_ATTESTATION_MESSAGE",
            "EXECUTION_PAYLOAD_ENVELOPE",
        ];
        // They all come at one instant: the ones of rank `LATER` or more then settle together,
        // however slowly a busy machine adds them, and go in the order of their rank.
        let came = Instant::now();
        for (number, kind) in kinds.iter().enumerate() {
            queue.add(Waiting {
                came,
                ..waiting(kind, number as u64)
            });
        }
        let order: Vec<&str> = (0..kinds.len())
            .map(|_| kinds[queue.next().slot as usize])
            .collect();
        assert_eq!(
            order,
            [
                "BLOCK_V2",
                "EXECUTION_PAYLOAD_ENVELOPE",
                "ATTESTATION",
                "ATTESTATION",
                "SYNC_COMMITTEE_MESSAGE",
                "AGGREGATE_AND_PROOF_V2",
                "PAYLOAD_ATTESTATION_MESSAGE",
                "AGGREGATION_SLOT",
                "VALIDATOR_REGISTRATION",
                "VOLUNTARY_EXIT",
            ]
        );
    }

    #[test]
    fn requests_of_one_rank_go_in_the_order_they_came() {
        let queue = Queue::default();
        for number in [5, 2, 9, 1] {
            queue.add(waiting("ATTESTATION", number));
        }
        let order: Vec<u32> = (0..4).map(|_| queue.next().slot).collect();
        assert_eq!(order, [1, 2, 5, 9]);
    }

    #[test]
    fn the_device_waits_until_a_request_comes() {
        let queue = Arc::new(Queue::default());
        let later = queue.clone();
        let adding = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            later.add(waiting("RANDAO_REVEAL", 7));
        });
        let start = std::time::Instant::now();
        assert_eq!(queue.next().slot, 7);
        assert!(start.elapsed() >= Duration::from_millis(90));
        adding.join().unwrap();
    }

    #[test]
    fn after_a_reveal_the_device_waits_for_the_block_and_not_for_a_proof() {
        let queue = Arc::new(Queue::default());
        queue.add(waiting("AGGREGATION_SLOT", 1));
        queue.add(waiting("SYNC_COMMITTEE_SELECTION_PROOF", 2));
        let later = queue.clone();
        let adding = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            later.add(waiting("BLOCK_V2", 3));
        });
        let start = Instant::now();
        let next = queue.next_before(start + HOLD, 1);
        assert_eq!(next.map(|n| n.slot), Some(3));
        assert!(start.elapsed() >= Duration::from_millis(90));
        adding.join().unwrap();
        // The proofs are still there, for after the proposal.
        assert_eq!(queue.next().slot, 1);
        assert_eq!(queue.next().slot, 2);
    }

    #[test]
    fn a_reveal_answered_from_the_kept_ones_keeps_the_device_for_the_block() {
        // The thread that receives requests answered the reveal itself and holds the device: a
        // proof waiting already, or coming after, waits for the block; a vote does not.
        let queue = Arc::new(Queue::default());
        queue.add(waiting("SYNC_COMMITTEE_SELECTION_PROOF", 1));
        queue.hold(Instant::now() + HOLD);
        let later = queue.clone();
        let adding = std::thread::spawn(move || {
            later.add(waiting("AGGREGATION_SLOT", 2));
            later.add(waiting("ATTESTATION", 3));
            std::thread::sleep(Duration::from_millis(100));
            later.add(waiting("BLOCK_V2", 4));
        });
        let start = Instant::now();
        let order: Vec<u32> = (0..2).map(|_| queue.next().slot).collect();
        assert_eq!(order, [3, 4]);
        assert!(start.elapsed() >= Duration::from_millis(90));
        adding.join().unwrap();
        // The block ended the hold: the proofs go now, in the order they came.
        assert!(queue.holding().is_none());
        assert_eq!(queue.next().slot, 1);
        assert_eq!(queue.next().slot, 2);
    }

    #[test]
    fn a_reveal_that_comes_with_a_proof_far_ahead_goes_first() {
        // As in slots 38 and 124 of a rehearsal: the proof came first, by a hair, while the
        // device had nothing to do, and the device took it before the reveal was in.
        let queue = Arc::new(Queue::default());
        queue.add(waiting("SYNC_COMMITTEE_SELECTION_PROOF", 1));
        let later = queue.clone();
        let adding = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            later.add(waiting("RANDAO_REVEAL", 2));
        });
        assert_eq!(queue.next().slot, 2);
        adding.join().unwrap();
        assert_eq!(queue.next().slot, 1);
    }

    #[test]
    fn a_request_not_due_in_the_slot_goes_once_it_has_waited() {
        let queue = Queue::default();
        let start = Instant::now();
        // One instant for all three, so that the two that wait settle together.
        let at = |kind, number| Waiting {
            came: start,
            ..waiting(kind, number)
        };
        queue.add(at("VALIDATOR_REGISTRATION", 1));
        queue.add(at("AGGREGATION_SLOT", 2));
        queue.add(at("ATTESTATION", 3));
        // A vote goes at once, the rest once it has waited, in the order of rank.
        assert_eq!(queue.next().slot, 3);
        assert!(start.elapsed() < SETTLE);
        assert_eq!(queue.next().slot, 2);
        assert!(start.elapsed() >= SETTLE);
        assert_eq!(queue.next().slot, 1);
        // While the device waits for its turn, a request that waited goes then.
        let queue = Queue::default();
        queue.add(waiting("SYNC_COMMITTEE_SELECTION_PROOF", 4));
        let until = Instant::now() + Duration::from_secs(5);
        let start = Instant::now();
        assert_eq!(queue.next_before(until, u8::MAX).map(|w| w.slot), Some(4));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_hold_with_no_block_ends_on_its_own() {
        let queue = Queue::default();
        queue.add(waiting("AGGREGATION_SLOT", 1));
        queue.hold(Instant::now() + Duration::from_millis(100));
        let start = Instant::now();
        assert_eq!(queue.next().slot, 1);
        assert!(start.elapsed() >= Duration::from_millis(90));
        assert!(queue.holding().is_none());
    }

    #[test]
    fn a_kept_answer_is_found_from_the_request_alone() {
        // What the receiving thread looks up is what the device was asked: the same command and data.
        let r = json!({
            "type": "RANDAO_REVEAL",
            "fork_info": {
                "fork": {"previous_version": "0x10000d1d", "current_version": "0x80000d1d", "epoch": "1"},
                "genesis_validators_root": format!("0x{}", "81".repeat(32))
            },
            "randao_reveal": {"epoch": "3"}
        });
        let Some(Ok((ins, data))) = kept_duty("RANDAO_REVEAL", 5, &r) else {
            panic!("a reveal's answer is kept");
        };
        assert_eq!(ins, device::RANDAO);
        assert_eq!(Some(data.clone()), randao_duty(5, &r).ok());
        let kept = Mutex::new(Kept::default());
        assert!(lock(&kept).answer(ins, &data, || Ok(vec![7; 96])).is_ok());
        assert_eq!(lock(&kept).answers.get(&(ins, data)), Some(&vec![7; 96]));
        // Another epoch, or a vote, is not looked up there.
        let mut other = r.clone();
        other["randao_reveal"]["epoch"] = json!("4");
        let Some(Ok((_, data))) = kept_duty("RANDAO_REVEAL", 5, &other) else {
            panic!("a reveal's answer is kept");
        };
        assert!(!lock(&kept).has(ins, &data));
        assert!(kept_duty("ATTESTATION", 5, &r).is_none());
        // A request that cannot be read is left to the device's turn, where it is refused.
        assert!(matches!(
            kept_duty("RANDAO_REVEAL", 5, &json!({})),
            Some(Err(_))
        ));
    }

    #[test]
    fn a_sync_committee_message_is_signed_while_the_block_is_awaited() {
        let queue = Queue::default();
        queue.add(waiting("AGGREGATION_SLOT", 1));
        queue.add(waiting("SYNC_COMMITTEE_MESSAGE", 2));
        let start = Instant::now();
        let next = queue.next_before(start + HOLD, 1);
        assert_eq!(next.map(|n| n.slot), Some(2));
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn when_no_block_comes_a_proof_waits_no_longer_than_the_hold() {
        let queue = Queue::default();
        queue.add(waiting("AGGREGATION_SLOT", 1));
        let start = Instant::now();
        assert!(queue
            .next_before(start + Duration::from_millis(100), 1)
            .is_none());
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_millis(90) && waited < Duration::from_secs(1),
            "{waited:?}"
        );
        assert_eq!(queue.next().slot, 1);
    }

    #[test]
    fn a_reveal_and_a_gloas_block_are_followed_by_the_rest_of_their_proposal() {
        let block = |version: &str| json!({ "beacon_block": { "version": version } });
        assert!(proposal_goes_on("RANDAO_REVEAL", &Value::Null));
        assert!(proposal_goes_on("BLOCK_V2", &block("GLOAS")));
        assert!(proposal_goes_on("BLOCK_V2", &block("gloas")));
        // Before Gloas a block ends its proposal, and an envelope always does.
        assert!(!proposal_goes_on("BLOCK_V2", &block("FULU")));
        assert!(!proposal_goes_on("BLOCK_V2", &Value::Null));
        assert!(!proposal_goes_on(
            "EXECUTION_PAYLOAD_ENVELOPE",
            &Value::Null
        ));
        assert!(!proposal_goes_on("AGGREGATION_SLOT", &Value::Null));
    }

    #[test]
    fn a_fork_is_known_by_its_name_in_capitals_or_in_small_letters() {
        let electra = electra_shape();
        // On a Fulu network, Nimbus's validator client writes "electra" and Lodestar's "FULU".
        for (name, kind) in [
            ("electra", 1),
            ("Fulu", 1),
            ("gloas", 3),
            ("deneb", 0),
            ("phase0", 0),
        ] {
            assert_eq!(
                on_hoodi_at_fulu(Some(name), &electra).ok(),
                Some(kind),
                "{name}"
            );
        }
        // An unknown name is refused, not hashed the way of the forks before Electra.
        for name in ["", "heze", "ELECTRA ", "electra2"] {
            assert!(
                matches!(on_hoodi_at_fulu(Some(name), &electra), Err(Bad(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn an_aggregate_that_names_no_fork_is_hashed_gloas_s_way_under_gloas_s_version() {
        // Lighthouse's validator client names no fork, and its aggregates keep Electra's shape in
        // Gloas: only the fork version they are signed under tells the two apart.
        let electra = electra_shape();
        for (network, [electra_version, fulu, gloas]) in SINCE_ELECTRA {
            let network = root(network);
            let kind =
                |config: &Config, fork| aggregate_kind(config, None, &electra, fork, &network);
            assert_eq!(kind(&config(None), electra_version).ok(), Some(1));
            assert_eq!(kind(&config(None), fulu).ok(), Some(1));
            assert_eq!(kind(&config(None), gloas).ok(), Some(3));
            // A version that is none of the three is refused: Deneb's on mainnet, an unknown one.
            for other in [[0x04, 0, 0, 0], [0x08, 0, 0, 0], [9; 4]] {
                assert!(
                    matches!(kind(&config(None), other), Err(Bad(_))),
                    "{other:?}"
                );
            }
            // The option is for the other networks: here it changes nothing.
            let mut told = config(None);
            told.gloas = Some(fulu);
            assert_eq!(kind(&told, fulu).ok(), Some(1));
            assert_eq!(kind(&told, gloas).ok(), Some(3));
        }
        // Another network: Gloas's version comes from the option, any other version is Electra's way.
        let devnet = [7; 32];
        let kind = |config: &Config, fork| aggregate_kind(config, None, &electra, fork, &devnet);
        assert_eq!(kind(&config(None), [1, 2, 3, 4]).ok(), Some(1));
        let mut told = config(None);
        told.gloas = Some([1, 2, 3, 4]);
        assert_eq!(kind(&told, [1, 2, 3, 4]).ok(), Some(3));
        assert_eq!(kind(&told, [1, 2, 3, 5]).ok(), Some(1));
    }

    #[test]
    fn on_another_network_an_exit_needs_the_option() {
        assert!(matches!(exit_version(&config(None), &[7; 32]), Err(Bad(_))));
        assert_eq!(
            exit_version(&config(Some([1, 2, 3, 4])), &[7; 32]).ok(),
            Some([1, 2, 3, 4])
        );
    }

    #[test]
    fn a_deposit_s_network_is_known_by_its_genesis_fork_version() {
        let plain = config(None);
        for (network, version) in [
            (CAPELLA[0].0, [0x00, 0x00, 0x00, 0x00]),
            (CAPELLA[1].0, [0x10, 0x00, 0x09, 0x10]),
            (CAPELLA[2].0, [0x90, 0x00, 0x00, 0x69]),
        ] {
            assert_eq!(deposit_network(&plain, version).ok(), Some(root(network)));
        }
        // Capella's version is not a genesis version.
        assert!(matches!(
            deposit_network(&plain, [0x40, 0x00, 0x09, 0x10]),
            Err(Bad(_))
        ));
        // Another network is the one given, whose version wins over a known one.
        let devnet = Config {
            genesis: Some(([0x10, 0x00, 0x0d, 0x1d], [7; 32])),
            ..config(None)
        };
        assert_eq!(
            deposit_network(&devnet, [0x10, 0x00, 0x0d, 0x1d]).ok(),
            Some([7; 32])
        );
        assert!(matches!(
            deposit_network(&devnet, [0x10, 0x00, 0x0d, 0x1e]),
            Err(Bad(_))
        ));
        let shadow = Config {
            genesis: Some(([0, 0, 0, 0], [8; 32])),
            ..config(None)
        };
        assert_eq!(deposit_network(&shadow, [0, 0, 0, 0]).ok(), Some([8; 32]));
    }

    #[test]
    fn a_proof_asked_again_is_not_asked_of_the_device() {
        let mut kept = Kept::default();
        let mut asked = 0;
        for _ in 0..3 {
            let answer = kept.answer(device::AGGREGATION_SLOT, &[1, 2], || {
                asked += 1;
                Ok(vec![9; 96])
            });
            assert_eq!(answer.ok(), Some(vec![9; 96]));
        }
        assert_eq!(asked, 1);
        // Other data, or another command with the same data, goes to the device.
        for (ins, data) in [(device::AGGREGATION_SLOT, [1, 3]), (device::RANDAO, [1, 2])] {
            let answer = kept.answer(ins, &data, || {
                asked += 1;
                Ok(vec![ins; 96])
            });
            assert_eq!(answer.ok(), Some(vec![ins; 96]));
        }
        assert_eq!(asked, 3);
    }

    #[test]
    fn a_refusal_is_not_kept() {
        let mut kept = Kept::default();
        let mut asked = 0;
        for _ in 0..2 {
            let answer = kept.answer(device::SYNC_SELECTION, &[4], || {
                asked += 1;
                Err(Device("the device is locked: enter its PIN".into()))
            });
            assert!(matches!(answer, Err(Device(_))));
        }
        assert_eq!(asked, 2);
        assert!(kept.answers.is_empty() && kept.order.is_empty());
    }

    #[test]
    fn the_oldest_answers_are_forgotten_first() {
        let mut kept = Kept::default();
        for n in 0..=KEPT as u32 {
            let data = n.to_le_bytes();
            assert!(kept
                .answer(device::RANDAO, &data, || Ok(data.to_vec()))
                .is_ok());
        }
        assert_eq!((kept.answers.len(), kept.order.len()), (KEPT, KEPT));
        let mut asked = Vec::new();
        for n in [1u32, KEPT as u32, 0] {
            let data = n.to_le_bytes();
            let answer = kept.answer(device::RANDAO, &data, || {
                asked.push(n);
                Ok(data.to_vec())
            });
            assert_eq!(answer.ok(), Some(data.to_vec()));
        }
        // Only the first one kept was forgotten.
        assert_eq!(asked, [0]);
    }

    /// A request of `kind` for epoch `epoch`, on a network whose fork `fork_epoch` changed the
    /// version from 1 to 2.
    fn at_epoch(kind: &str, epoch: u64, fork_epoch: u64) -> Value {
        let mut r = json!({
            "type": kind,
            "fork_info": {
                "fork": {
                    "previous_version": "0x00000001",
                    "current_version": "0x00000002",
                    "epoch": fork_epoch.to_string(),
                },
                "genesis_validators_root": format!("0x{}", "42".repeat(32)),
            },
        });
        let slot = (epoch * 32 + 5).to_string();
        match kind {
            "ATTESTATION" => r["attestation"] = json!({ "target": { "epoch": epoch.to_string() } }),
            "SYNC_COMMITTEE_MESSAGE" => r["sync_committee_message"] = json!({ "slot": slot }),
            "BLOCK_V2" => r["beacon_block"] = json!({ "block_header": { "slot": slot } }),
            "RANDAO_REVEAL" => r["randao_reveal"] = json!({ "epoch": epoch.to_string() }),
            _ => r["aggregation_slot"] = json!({ "slot": slot }),
        }
        r
    }

    #[test]
    fn a_reveal_signed_ahead_is_the_one_the_proposal_asks_for() {
        let (mut ahead, mut kept) = (Ahead::default(), Kept::default());
        ahead.note(3, "ATTESTATION", &at_epoch("ATTESTATION", 9, 0), &kept);
        let mut signed = Vec::new();
        while let Some((_, duty)) = ahead.take(&kept) {
            let answer = kept.answer(device::RANDAO, &duty, || Ok(vec![duty[duty.len() - 8]; 96]));
            assert!(answer.is_ok());
            signed.push(duty);
        }
        // This epoch's reveal and the next one's, in that order.
        for (duty, epoch) in signed.iter().zip([9, 10]) {
            assert_eq!(
                Some(duty),
                randao_duty(3, &at_epoch("RANDAO_REVEAL", epoch, 0))
                    .ok()
                    .as_ref()
            );
        }
        assert_eq!(signed.len(), 2);
        // The proposal's own request finds it kept: the device is not asked.
        let Ok(asked) = randao_duty(3, &at_epoch("RANDAO_REVEAL", 10, 0)) else {
            panic!("no duty for the request")
        };
        let answer = kept.answer(device::RANDAO, &asked, || panic!("asked of the device"));
        assert_eq!(answer.ok(), Some(vec![10; 96]));
        // Nothing is left in line, and the same epochs noted again put nothing back.
        ahead.note(
            3,
            "SYNC_COMMITTEE_MESSAGE",
            &at_epoch("SYNC_COMMITTEE_MESSAGE", 9, 0),
            &kept,
        );
        assert!(!ahead.waiting(&kept) && ahead.take(&kept).is_none());
    }

    #[test]
    fn a_reveal_is_put_in_line_by_the_requests_that_name_the_current_epoch() {
        let kept = Kept::default();
        for kind in [
            "ATTESTATION",
            "SYNC_COMMITTEE_MESSAGE",
            "BLOCK_V2",
            "RANDAO_REVEAL",
        ] {
            let mut ahead = Ahead::default();
            ahead.note(0, kind, &at_epoch(kind, 4, 0), &kept);
            assert_eq!(
                ahead.due.keys().copied().collect::<Vec<_>>(),
                [(4, 0), (5, 0)],
                "{kind}"
            );
        }
        // A selection proof is asked epochs ahead, and an aggregate follows a vote.
        for kind in [
            "AGGREGATION_SLOT",
            "SYNC_COMMITTEE_SELECTION_PROOF",
            "AGGREGATE_AND_PROOF",
        ] {
            let mut ahead = Ahead::default();
            ahead.note(0, kind, &at_epoch(kind, 4, 0), &kept);
            assert!(ahead.due.is_empty(), "{kind}");
        }
    }

    #[test]
    fn a_key_s_past_epochs_leave_the_line_and_the_earliest_epoch_goes_first() {
        let (mut ahead, kept) = (Ahead::default(), Kept::default());
        ahead.note(1, "ATTESTATION", &at_epoch("ATTESTATION", 7, 0), &kept);
        ahead.note(2, "ATTESTATION", &at_epoch("ATTESTATION", 6, 0), &kept);
        ahead.note(1, "ATTESTATION", &at_epoch("ATTESTATION", 8, 0), &kept);
        assert_eq!(
            ahead.due.keys().copied().collect::<Vec<_>>(),
            [(6, 2), (7, 2), (8, 1), (9, 1)]
        );
        assert_eq!(
            ahead.take(&kept),
            randao_duty(2, &at_epoch("RANDAO_REVEAL", 6, 0))
                .ok()
                .map(|duty| ((6, 2), duty))
        );
    }

    #[test]
    fn a_reveal_after_a_fork_is_signed_under_the_version_the_request_gives_for_it() {
        let (mut ahead, kept) = (Ahead::default(), Kept::default());
        // The fork comes at epoch 5: the reveal of epoch 4 is under version 1, of epoch 5 under 2.
        ahead.note(0, "ATTESTATION", &at_epoch("ATTESTATION", 4, 5), &kept);
        let versions: Vec<_> = ahead.due.values().map(|duty| duty[4..8].to_vec()).collect();
        assert_eq!(versions, [vec![0, 0, 0, 1], vec![0, 0, 0, 2]]);
    }

    #[test]
    fn the_line_has_room_for_every_key_and_share_twice() {
        let (mut ahead, kept) = (Ahead::default(), Kept::default());
        for slot in 0..100 {
            ahead.note(slot, "ATTESTATION", &at_epoch("ATTESTATION", 4, 0), &kept);
        }
        assert_eq!(ahead.due.len(), AHEAD);
    }

    fn proof_for(slot: u64) -> Value {
        json!({ "sync_aggregator_selection_data": { "slot": slot.to_string(), "subcommittee_index": "0" } })
    }

    #[test]
    fn a_sync_proof_for_the_slot_under_way_goes_before_the_aggregates() {
        let proof = "SYNC_COMMITTEE_SELECTION_PROOF";
        // The slot of the latest request made in its slot, the next one, and an earlier one.
        assert_eq!(rank_in(proof, &proof_for(164), Some(164)), NOW);
        assert_eq!(rank_in(proof, &proof_for(164), Some(163)), NOW);
        assert_eq!(rank_in(proof, &proof_for(100), Some(164)), NOW);
        // A later slot, a proof before any such request, or one that names no slot: asked ahead.
        assert_eq!(rank_in(proof, &proof_for(166), Some(164)), rank(proof));
        assert_eq!(rank_in(proof, &proof_for(227), Some(164)), rank(proof));
        assert_eq!(rank_in(proof, &proof_for(164), None), rank(proof));
        assert_eq!(rank_in(proof, &Value::Null, Some(164)), rank(proof));
        // After the votes and sync committee messages, before the aggregates and the payload
        // timeliness votes, and above what is served while a block is awaited.
        assert!(rank("ATTESTATION") < NOW && rank("SYNC_COMMITTEE_MESSAGE") < NOW && NOW > 1);
        for later in [
            "AGGREGATE_AND_PROOF_V2",
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
            "PAYLOAD_ATTESTATION_MESSAGE",
        ] {
            assert!(NOW < rank(later), "{later}");
        }
        // Another kind keeps its rank.
        let slot = json!({ "aggregation_slot": { "slot": "164" } });
        assert_eq!(
            rank_in("AGGREGATION_SLOT", &slot, Some(164)),
            rank("AGGREGATION_SLOT")
        );
    }

    #[test]
    fn the_slot_a_request_is_made_in() {
        let made = |kind: &str, r: Value| made_in(kind, &r);
        assert_eq!(
            made("ATTESTATION", json!({ "attestation": { "slot": "5" } })),
            Some(5)
        );
        let message = json!({ "sync_committee_message": { "slot": "6" } });
        assert_eq!(made("SYNC_COMMITTEE_MESSAGE", message), Some(6));
        let block = json!({ "beacon_block": { "block_header": { "slot": "7" } } });
        assert_eq!(made("BLOCK_V2", block), Some(7));
        // A payload timeliness vote, wrapped with its version or not.
        let wrapped = json!({ "payload_attestation_message": { "version": "GLOAS", "data": { "slot": "8" } } });
        assert_eq!(made("PAYLOAD_ATTESTATION_MESSAGE", wrapped), Some(8));
        let bare = json!({ "payload_attestation_message": { "slot": "9" } });
        assert_eq!(made("PAYLOAD_ATTESTATION_MESSAGE", bare), Some(9));
        // Asked ahead, or later in the slot.
        assert_eq!(made("SYNC_COMMITTEE_SELECTION_PROOF", proof_for(10)), None);
        let slot = json!({ "aggregation_slot": { "slot": "11" } });
        assert_eq!(made("AGGREGATION_SLOT", slot), None);
        assert_eq!(
            made(
                "RANDAO_REVEAL",
                json!({ "randao_reveal": { "epoch": "1" } })
            ),
            None
        );
    }

    #[test]
    fn lodestar_s_proof_of_the_slot_goes_after_the_votes_and_before_the_rest() {
        // As in slot 164 on the chip, the requests waiting while the device signs another.
        let queue = Queue::default();
        let now = |number| Waiting {
            rank: NOW,
            ..waiting("SYNC_COMMITTEE_SELECTION_PROOF", number)
        };
        queue.add(waiting("AGGREGATE_AND_PROOF_V2", 1));
        queue.add(now(2));
        queue.add(waiting("SYNC_COMMITTEE_MESSAGE", 3));
        queue.add(waiting("ATTESTATION", 4));
        queue.add(waiting("PAYLOAD_ATTESTATION_MESSAGE", 5));
        queue.add(waiting("SYNC_COMMITTEE_SELECTION_PROOF", 6));
        let served: Vec<u32> = (0..6).map(|_| queue.next().slot).collect();
        assert_eq!(served, [3, 4, 2, 1, 5, 6]);
        // While a block is awaited, it waits with the other proofs.
        queue.add(now(7));
        let start = Instant::now();
        assert!(queue
            .next_before(start + Duration::from_millis(100), 1)
            .is_none());
        assert_eq!(queue.next().slot, 7);
    }
}
