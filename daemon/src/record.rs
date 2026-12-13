//! A derived key's record outside the device: its export written as an EIP-3076 file, and the
//! floor a key is started from, read from such a file.
//!
//! For each key the device keeps the highest source and target epochs of the votes it signed and
//! the highest slot of its blocks, and refuses whatever could conflict with them. That is the
//! minimal form of EIP-3076: a signer that takes those three numbers refuses everything the device
//! could have signed. The other way, a file written by another signer gives its highest three
//! numbers for the key, and the device starts the key from them.

use serde_json::{json, Value};

/// key 4 (big endian) | validator key 48 | genesis_validators_root 32 | flags 1 | source 8 |
/// target 8 | block slot 8 | tag 32: an export as the device gives it.
pub const SIZE: usize = 141;
/// The device shows the numbers of a floor on its screen, and refuses longer ones.
const LIMIT: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// The highest source and target epochs of the votes signed, if one was.
    pub votes: Option<(u64, u64)>,
    /// The highest slot of the blocks signed, if one was.
    pub block: Option<u64>,
}

impl std::fmt::Display for Floor {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self.votes {
            Some((source, target)) => write!(f, "votes: source {source}, target {target}")?,
            None => write!(f, "votes: none signed")?,
        }
        match self.block {
            Some(slot) => write!(f, "; blocks: slot {slot}"),
            None => write!(f, "; blocks: none signed"),
        }
    }
}

pub struct Export {
    pub key: u32,
    pub pubkey: [u8; 48],
    pub root: [u8; 32],
    pub floor: Floor,
}

/// The fields of an export. Its tag is the device's to check.
pub fn read_export(blob: &[u8]) -> Result<Export, String> {
    if blob.len() != SIZE {
        return Err(format!("an export has {SIZE} bytes, not {}", blob.len()));
    }
    let flags = blob[84];
    if flags & !3 != 0 {
        return Err(format!(
            "an export with flags {flags:#04x}, which the device never writes"
        ));
    }
    let number = |at: usize| u64::from_le_bytes(blob[at..at + 8].try_into().expect("8 bytes"));
    Ok(Export {
        key: u32::from_be_bytes(blob[..4].try_into().expect("4 bytes")),
        pubkey: blob[4..52].try_into().expect("48 bytes"),
        root: blob[52..84].try_into().expect("32 bytes"),
        floor: Floor {
            votes: (flags & 1 != 0).then(|| (number(85), number(93))),
            block: (flags & 2 != 0).then(|| number(101)),
        },
    })
}

/// An export as an EIP-3076 file, format version 5, in its minimal form: one vote with the highest
/// source and target, one block at the highest slot. The device keeps no signing root, and without
/// one a signer that takes the file refuses that vote and that block even when asked again.
pub fn interchange(export: &Export) -> Value {
    let blocks: Vec<Value> = export
        .floor
        .block
        .map(|slot| json!({ "slot": slot.to_string() }))
        .into_iter()
        .collect();
    let votes: Vec<Value> = export
        .floor
        .votes
        .map(|(source, target)| {
            json!({ "source_epoch": source.to_string(), "target_epoch": target.to_string() })
        })
        .into_iter()
        .collect();
    json!({
        "metadata": {
            "interchange_format_version": "5",
            "genesis_validators_root": format!("0x{}", hex::encode(export.root)),
        },
        "data": [{
            "pubkey": format!("0x{}", hex::encode(export.pubkey)),
            "signed_blocks": blocks,
            "signed_attestations": votes,
        }],
    })
}

fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text)).ok()?;
    bytes.try_into().ok()
}

/// A number of the file: EIP-3076 writes them as decimal strings.
fn number(value: &Value, what: &str) -> Result<u64, String> {
    value
        .as_str()
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .ok_or(format!(
            "{what} is not a number written as a string: {value}"
        ))
}

fn list<'a>(entry: &'a Value, field: &str) -> Result<&'a Vec<Value>, String> {
    entry[field]
        .as_array()
        .ok_or(format!("an entry of the key has no list {field}"))
}

/// The floor of a key in an EIP-3076 file, and the network the file is for: the highest source,
/// target and block slot over every entry of that key, since the format lets a key come more than
/// once. Every vote and block of the key is read, and a field that can't be read refuses the whole
/// file: a floor taken from part of it could be too low.
pub fn floor(file: &Value, pubkey: &[u8]) -> Result<(Floor, [u8; 32]), String> {
    let metadata = &file["metadata"];
    if metadata["interchange_format_version"].as_str() != Some("5") {
        return Err("not an EIP-3076 file of format version 5".into());
    }
    let root = metadata["genesis_validators_root"]
        .as_str()
        .and_then(fixed::<32>)
        .ok_or("the file's genesis_validators_root is not 32 bytes in hex")?;
    let data = file["data"]
        .as_array()
        .ok_or("the file has no list of validators (data)")?;
    let (mut found, mut floor) = (
        false,
        Floor {
            votes: None,
            block: None,
        },
    );
    for entry in data {
        let key = entry["pubkey"]
            .as_str()
            .and_then(fixed::<48>)
            .ok_or("an entry whose pubkey is not 48 bytes in hex")?;
        if key[..] != *pubkey {
            continue;
        }
        found = true;
        for block in list(entry, "signed_blocks")? {
            let slot = number(&block["slot"], "a block's slot")?;
            floor.block = Some(floor.block.map_or(slot, |last| last.max(slot)));
        }
        for vote in list(entry, "signed_attestations")? {
            let source = number(&vote["source_epoch"], "a vote's source_epoch")?;
            let target = number(&vote["target_epoch"], "a vote's target_epoch")?;
            if source > target {
                return Err(format!(
                    "a vote whose source {source} comes after its target {target}"
                ));
            }
            floor.votes = Some(match floor.votes {
                None => (source, target),
                Some((s, t)) => (s.max(source), t.max(target)),
            });
        }
    }
    if !found {
        return Err(format!(
            "the file has nothing for the key 0x{}",
            hex::encode(pubkey)
        ));
    }
    if floor.votes.is_none() && floor.block.is_none() {
        return Err(
            "the file gives the key no vote and no block: if it never signed, start it as new"
                .into(),
        );
    }
    if floor.votes.is_some_and(|(_, target)| target >= LIMIT)
        || floor.block.is_some_and(|slot| slot >= LIMIT)
    {
        return Err(format!(
            "a number of {LIMIT} or more, which the device can't show"
        ));
    }
    Ok((floor, root))
}

/// The command that starts key `key` from `floor`, on the network of `root`.
pub fn floor_command(key: u32, floor: &Floor, root: &[u8; 32]) -> Vec<u8> {
    let (source, target) = floor.votes.unwrap_or((0, 0));
    let flags = u8::from(floor.votes.is_some()) | (u8::from(floor.block.is_some()) << 1);
    let mut out = key.to_be_bytes().to_vec();
    out.push(flags);
    out.extend_from_slice(&source.to_le_bytes());
    out.extend_from_slice(&target.to_le_bytes());
    out.extend_from_slice(&floor.block.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(root);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 48] = [0xAB; 48];
    const ROOT: [u8; 32] = [0x42; 32];

    fn export(flags: u8, source: u64, target: u64, slot: u64) -> Vec<u8> {
        let mut blob = 7u32.to_be_bytes().to_vec();
        blob.extend_from_slice(&KEY);
        blob.extend_from_slice(&ROOT);
        blob.push(flags);
        for n in [source, target, slot] {
            blob.extend_from_slice(&n.to_le_bytes());
        }
        blob.extend_from_slice(&[0x55; 32]);
        blob
    }

    fn file(data: Value) -> Value {
        json!({
            "metadata": {
                "interchange_format_version": "5",
                "genesis_validators_root": format!("0x{}", hex::encode(ROOT)),
            },
            "data": data,
        })
    }

    fn entry(key: &[u8], blocks: &[u64], votes: &[(u64, u64)]) -> Value {
        json!({
            "pubkey": format!("0x{}", hex::encode(key)),
            "signed_blocks": blocks.iter().map(|s| json!({ "slot": s.to_string() })).collect::<Vec<_>>(),
            "signed_attestations": votes.iter().map(|(s, t)| json!({
                "source_epoch": s.to_string(),
                "target_epoch": t.to_string(),
                "signing_root": format!("0x{}", hex::encode([s.to_le_bytes(), t.to_le_bytes()].concat()).repeat(2)),
            })).collect::<Vec<_>>(),
        })
    }

    #[test]
    fn an_export_written_as_eip_3076_gives_back_its_record() {
        for (flags, floor) in [
            (
                3,
                Floor {
                    votes: Some((11, 12)),
                    block: Some(100),
                },
            ),
            (
                1,
                Floor {
                    votes: Some((11, 12)),
                    block: None,
                },
            ),
            (
                2,
                Floor {
                    votes: None,
                    block: Some(100),
                },
            ),
        ] {
            let blob = export(
                flags,
                11,
                if flags & 1 != 0 { 12 } else { 0 },
                100 * u64::from(flags >> 1),
            );
            let read = read_export(&blob).unwrap();
            assert_eq!(
                (read.key, read.pubkey, read.root, read.floor),
                (7, KEY, ROOT, floor)
            );
            let written = interchange(&read);
            // Numbers are strings, the version too, as EIP-3076 writes them.
            assert_eq!(written["metadata"]["interchange_format_version"], "5");
            let text = serde_json::to_string(&written).unwrap();
            assert_eq!(
                super::floor(&serde_json::from_str(&text).unwrap(), &KEY).unwrap(),
                (floor, ROOT)
            );
        }
        let written = interchange(&read_export(&export(3, 11, 12, 100)).unwrap());
        assert_eq!(
            written["data"][0]["signed_blocks"],
            json!([{ "slot": "100" }])
        );
        assert_eq!(
            written["data"][0]["signed_attestations"],
            json!([{ "source_epoch": "11", "target_epoch": "12" }])
        );
        // A record with nothing signed is written with empty lists.
        let empty = interchange(&read_export(&export(0, 0, 0, 0)).unwrap());
        assert_eq!(empty["data"][0]["signed_blocks"], json!([]));
        assert_eq!(empty["data"][0]["signed_attestations"], json!([]));
    }

    #[test]
    fn an_export_that_is_not_one_is_refused() {
        assert!(read_export(&export(3, 1, 2, 3)[1..]).is_err());
        assert!(read_export(&export(4, 1, 2, 3)).is_err());
    }

    #[test]
    fn the_floor_is_the_highest_of_every_entry_of_the_key() {
        let other = [0xCD; 48];
        let data = json!([
            entry(&KEY, &[100, 7], &[(3, 9), (8, 10)]),
            entry(&other, &[900], &[(90, 91)]),
            // The same key again, its letters in capitals.
            json!({
                "pubkey": format!("0x{}", hex::encode_upper(KEY)),
                "signed_blocks": [{ "slot": "101" }],
                "signed_attestations": [{ "source_epoch": "9", "target_epoch": "9" }],
            }),
        ]);
        let (floor, root) = floor(&file(data.clone()), &KEY).unwrap();
        assert_eq!(
            floor,
            Floor {
                votes: Some((9, 10)),
                block: Some(101)
            }
        );
        assert_eq!(root, ROOT);
        let (theirs, _) = super::floor(&file(data), &other).unwrap();
        assert_eq!(
            theirs,
            Floor {
                votes: Some((90, 91)),
                block: Some(900)
            }
        );
        // Votes alone, blocks alone.
        let (votes, _) = super::floor(&file(json!([entry(&KEY, &[], &[(1, 2)])])), &KEY).unwrap();
        assert_eq!(
            votes,
            Floor {
                votes: Some((1, 2)),
                block: None
            }
        );
        let (blocks, _) = super::floor(&file(json!([entry(&KEY, &[5], &[])])), &KEY).unwrap();
        assert_eq!(
            blocks,
            Floor {
                votes: None,
                block: Some(5)
            }
        );
    }

    #[test]
    fn a_file_that_can_t_give_a_whole_floor_is_refused() {
        let good = || file(json!([entry(&KEY, &[100], &[(11, 12)])]));
        let refused = |change: &dyn Fn(&mut Value), why: &str| {
            let mut changed = good();
            change(&mut changed);
            let error = floor(&changed, &KEY).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        };
        assert!(floor(&good(), &KEY).is_ok());
        refused(
            &|f| f["metadata"]["interchange_format_version"] = json!("4"),
            "version 5",
        );
        refused(
            &|f| f["metadata"]["interchange_format_version"] = json!(5),
            "version 5",
        );
        refused(
            &|f| f["metadata"]["genesis_validators_root"] = json!("0x42"),
            "32 bytes",
        );
        refused(&|f| f["data"] = json!({}), "no list");
        refused(&|f| f["data"][0]["pubkey"] = json!("0xAB"), "48 bytes");
        refused(
            &|f| f["data"][0]["pubkey"] = json!(format!("0x{}", hex::encode([1; 48]))),
            "nothing for the key",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"] = Value::Null,
            "signed_blocks",
        );
        refused(
            &|f| f["data"][0]["signed_attestations"] = Value::Null,
            "signed_attestations",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"][0]["slot"] = json!(100),
            "not a number written as a string",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"][0]["slot"] = json!("-1"),
            "not a number",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"][0]["slot"] = json!("1e3"),
            "not a number",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"][0]["slot"] = json!("18446744073709551616"),
            "not a number",
        );
        refused(
            &|f| f["data"][0]["signed_attestations"][0]["source_epoch"] = json!("13"),
            "comes after its target",
        );
        refused(
            &|f| f["data"][0]["signed_attestations"][0]["target_epoch"] = json!("1000000000000"),
            "can't show",
        );
        refused(
            &|f| f["data"][0]["signed_blocks"][0]["slot"] = json!("1000000000000"),
            "can't show",
        );
        refused(
            &|f| {
                f["data"][0]["signed_blocks"] = json!([]);
                f["data"][0]["signed_attestations"] = json!([]);
            },
            "no vote and no block",
        );
        // A field of another key that can't be read refuses the file too: it may be this key's.
        refused(
            &|f| {
                let mut broken = entry(&[1; 48], &[1], &[]);
                broken["pubkey"] = json!("0x01");
                f["data"].as_array_mut().unwrap().push(broken);
            },
            "48 bytes",
        );
    }

    #[test]
    fn a_floor_is_sent_with_its_flags_and_its_network() {
        let command = floor_command(
            7,
            &Floor {
                votes: Some((11, 12)),
                block: Some(100),
            },
            &ROOT,
        );
        assert_eq!(command.len(), 4 + 57);
        assert_eq!(&command[..5], &[0, 0, 0, 7, 3]);
        assert_eq!(&command[5..13], &11u64.to_le_bytes());
        assert_eq!(&command[13..21], &12u64.to_le_bytes());
        assert_eq!(&command[21..29], &100u64.to_le_bytes());
        assert_eq!(&command[29..], &ROOT);
        let votes = floor_command(
            7,
            &Floor {
                votes: Some((1, 2)),
                block: None,
            },
            &ROOT,
        );
        assert_eq!((votes[4], &votes[21..29]), (1, &[0u8; 8][..]));
        let blocks = floor_command(
            7,
            &Floor {
                votes: None,
                block: Some(5),
            },
            &ROOT,
        );
        assert_eq!((blocks[4], &blocks[5..21]), (2, &[0u8; 16][..]));
    }
}
