//! The roots of what a Gloas payload envelope holds, from the JSON of the remote-signing API: the
//! execution payload and the execution requests. The device hashes the envelope itself, from
//! these two roots and the envelope's other fields, as it hashes a block from its header.
//!
//! Since Gloas (EIP-7688) both are progressive containers and their lists progressive lists
//! (EIP-7495, EIP-7916): a list is hashed on a spine of subtrees of 1, 4, 16... chunks whatever
//! its limit, which only bounds its length, and a container mixes in which of its fields are
//! active.

use crate::{bad, bytes, number, sized, Failure::Bad, Res};
use serde_json::Value;
use sha2::{Digest, Sha256};

type Chunk = [u8; 32];

fn hash(a: &Chunk, b: &Chunk) -> Chunk {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// The root of a tree of `limit` leaves, rounded up to a power of two, the missing ones zero.
fn merkleize(chunks: &[Chunk], limit: usize) -> Chunk {
    let mut level = chunks.to_vec();
    let mut zero = [0u8; 32];
    let mut width = 1;
    while width < limit {
        if level.len() % 2 == 1 {
            level.push(zero);
        }
        level = level.chunks(2).map(|p| hash(&p[0], &p[1])).collect();
        zero = hash(&zero, &zero);
        width *= 2;
    }
    level.first().copied().unwrap_or(zero)
}

/// EIP-7916: subtrees of 1, 4, 16... chunks on a spine that leans right, closed by a zero node.
fn merkleize_progressive(chunks: &[Chunk]) -> Chunk {
    fn from(chunks: &[Chunk], width: usize) -> Chunk {
        if chunks.is_empty() {
            return [0u8; 32];
        }
        let here = chunks.len().min(width);
        hash(
            &merkleize(&chunks[..here], width),
            &from(&chunks[here..], width * 4),
        )
    }
    from(chunks, 1)
}

fn word(n: u64) -> Chunk {
    let mut w = [0u8; 32];
    w[..8].copy_from_slice(&n.to_le_bytes());
    w
}

/// A list's root: its contents, then its length.
fn with_length(root: Chunk, length: usize) -> Chunk {
    hash(&root, &word(length as u64))
}

/// A progressive container whose `width` fields are all active.
fn progressive_container(fields: &[Chunk]) -> Chunk {
    let active = (1u64 << fields.len()) - 1;
    hash(&merkleize_progressive(fields), &word(active))
}

fn pack(data: &[u8]) -> Vec<Chunk> {
    data.chunks(32)
        .map(|c| {
            let mut chunk = [0u8; 32];
            chunk[..c.len()].copy_from_slice(c);
            chunk
        })
        .collect()
}

fn fixed<const N: usize>(v: &Value, what: &str) -> Res<Chunk> {
    let data = sized::<N>(v, what)?;
    let chunks = pack(&data);
    Ok(merkleize(&chunks, chunks.len()))
}

fn uint64(v: &Value, what: &str) -> Res<Chunk> {
    Ok(word(number(v, what)?))
}

/// A Uint256, written in decimal by the API.
fn uint256(v: &Value, what: &str) -> Res<Chunk> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return bad(format!("{what}: missing")),
    };
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return bad(format!("{what}: not a number"));
    }
    let mut limbs = [0u64; 4];
    for digit in text.bytes() {
        let mut carry = u128::from(digit - b'0');
        for limb in limbs.iter_mut() {
            let x = u128::from(*limb) * 10 + carry;
            *limb = x as u64;
            carry = x >> 64;
        }
        if carry != 0 {
            return bad(format!("{what}: more than 256 bits"));
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
    }
    Ok(out)
}

/// A ByteList of at most `limit` bytes.
fn byte_list(v: &Value, limit: usize, what: &str) -> Res<Chunk> {
    let data = bytes(v, what)?;
    if data.len() > limit {
        return bad(format!("{what}: at most {limit} bytes"));
    }
    Ok(with_length(
        merkleize(&pack(&data), limit.div_ceil(32)),
        data.len(),
    ))
}

/// A ProgressiveList of bytes.
fn progressive_bytes(v: &Value, what: &str) -> Res<Chunk> {
    let data = bytes(v, what)?;
    Ok(with_length(merkleize_progressive(&pack(&data)), data.len()))
}

/// The limits of Gloas's lists that have one, in the mainnet preset. A limit plays no part in a
/// progressive list's root, but a longer list is not valid: the chain refuses it.
const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1 << 20;
const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 16;
const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;
const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;
const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;

/// A ProgressiveList of containers, each hashed by `element`, of at most `limit` if it has one.
fn progressive_list(
    v: &Value,
    limit: Option<usize>,
    what: &str,
    element: impl Fn(&Value) -> Res<Chunk>,
) -> Res<Chunk> {
    let items = v
        .as_array()
        .ok_or_else(|| Bad(format!("{what}: not a list")))?;
    if let Some(limit) = limit.filter(|limit| items.len() > *limit) {
        return bad(format!("{what}: at most {limit}"));
    }
    let roots = items.iter().map(element).collect::<Res<Vec<_>>>()?;
    Ok(with_length(merkleize_progressive(&roots), roots.len()))
}

fn container(fields: &[Chunk]) -> Chunk {
    merkleize(fields, fields.len())
}

fn withdrawal(w: &Value) -> Res<Chunk> {
    Ok(container(&[
        uint64(&w["index"], "withdrawal index")?,
        uint64(&w["validator_index"], "withdrawal validator_index")?,
        fixed::<20>(&w["address"], "withdrawal address")?,
        uint64(&w["amount"], "withdrawal amount")?,
    ]))
}

/// hash_tree_root of a Gloas ExecutionPayload: a progressive container of 19 fields.
pub fn payload_root(p: &Value) -> Res<Chunk> {
    if !p.is_object() {
        return bad("payload: missing");
    }
    let mut fields = vec![
        fixed::<32>(&p["parent_hash"], "parent_hash")?,
        fixed::<20>(&p["fee_recipient"], "fee_recipient")?,
        fixed::<32>(&p["state_root"], "state_root")?,
        fixed::<32>(&p["receipts_root"], "receipts_root")?,
        fixed::<256>(&p["logs_bloom"], "logs_bloom")?,
        fixed::<32>(&p["prev_randao"], "prev_randao")?,
        uint64(&p["block_number"], "block_number")?,
        uint64(&p["gas_limit"], "gas_limit")?,
        uint64(&p["gas_used"], "gas_used")?,
        uint64(&p["timestamp"], "timestamp")?,
        byte_list(&p["extra_data"], 32, "extra_data")?,
        uint256(&p["base_fee_per_gas"], "base_fee_per_gas")?,
        fixed::<32>(&p["block_hash"], "block_hash")?,
    ];
    fields.push(progressive_list(
        &p["transactions"],
        Some(MAX_TRANSACTIONS_PER_PAYLOAD),
        "transactions",
        |t| progressive_bytes(t, "transaction"),
    )?);
    fields.push(progressive_list(
        &p["withdrawals"],
        Some(MAX_WITHDRAWALS_PER_PAYLOAD),
        "withdrawals",
        withdrawal,
    )?);
    fields.push(uint64(&p["blob_gas_used"], "blob_gas_used")?);
    fields.push(uint64(&p["excess_blob_gas"], "excess_blob_gas")?);
    fields.push(progressive_bytes(
        &p["block_access_list"],
        "block_access_list",
    )?);
    fields.push(uint64(&p["slot_number"], "slot_number")?);
    Ok(progressive_container(&fields))
}

/// hash_tree_root of Gloas's ExecutionRequests: a progressive container of 5 lists.
pub fn requests_root(r: &Value) -> Res<Chunk> {
    if !r.is_object() {
        return bad("execution_requests: missing");
    }
    let fields = [
        progressive_list(&r["deposits"], None, "deposits", |d| {
            Ok(container(&[
                fixed::<48>(&d["pubkey"], "deposit pubkey")?,
                fixed::<32>(&d["withdrawal_credentials"], "withdrawal_credentials")?,
                uint64(&d["amount"], "deposit amount")?,
                fixed::<96>(&d["signature"], "deposit signature")?,
                uint64(&d["index"], "deposit index")?,
            ]))
        })?,
        progressive_list(
            &r["withdrawals"],
            Some(MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD),
            "withdrawal requests",
            |w| {
                Ok(container(&[
                    fixed::<20>(&w["source_address"], "source_address")?,
                    fixed::<48>(&w["validator_pubkey"], "validator_pubkey")?,
                    uint64(&w["amount"], "withdrawal request amount")?,
                ]))
            },
        )?,
        progressive_list(
            &r["consolidations"],
            Some(MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD),
            "consolidations",
            |c| {
                Ok(container(&[
                    fixed::<20>(&c["source_address"], "source_address")?,
                    fixed::<48>(&c["source_pubkey"], "source_pubkey")?,
                    fixed::<48>(&c["target_pubkey"], "target_pubkey")?,
                ]))
            },
        )?,
        progressive_list(
            &r["builder_deposits"],
            Some(MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD),
            "builder_deposits",
            |d| {
                Ok(container(&[
                    fixed::<48>(&d["pubkey"], "builder deposit pubkey")?,
                    fixed::<32>(&d["withdrawal_credentials"], "withdrawal_credentials")?,
                    uint64(&d["amount"], "builder deposit amount")?,
                    fixed::<96>(&d["signature"], "builder deposit signature")?,
                ]))
            },
        )?,
        progressive_list(
            &r["builder_exits"],
            Some(MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD),
            "builder_exits",
            |e| {
                Ok(container(&[
                    fixed::<20>(&e["source_address"], "source_address")?,
                    fixed::<48>(&e["pubkey"], "builder exit pubkey")?,
                ]))
            },
        )?,
    ];
    Ok(progressive_container(&fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(a: &Chunk, b: &Chunk) -> Chunk {
        hash(a, b)
    }

    #[test]
    fn a_progressive_spine_holds_1_then_4_then_16_chunks() {
        let c: Vec<Chunk> = (1..=6u8).map(|i| [i; 32]).collect();
        let zero = [0u8; 32];
        assert_eq!(merkleize_progressive(&[]), zero);
        assert_eq!(merkleize_progressive(&c[..1]), h(&c[0], &zero));
        let four = h(&h(&c[1], &c[2]), &h(&c[3], &c[4]));
        assert_eq!(merkleize_progressive(&c[..5]), h(&c[0], &h(&four, &zero)));
        // The sixth chunk opens the level of 16, padded with zeros.
        let mut sixteen = vec![c[5]];
        sixteen.resize(16, zero);
        assert_eq!(
            merkleize_progressive(&c[..6]),
            h(&c[0], &h(&four, &h(&merkleize(&sixteen, 16), &zero)))
        );
    }

    #[test]
    fn a_uint256_is_read_in_decimal() {
        let big = Value::String(
            "115792089237316195423570985008687907853269984665640564039457584007913129639935".into(),
        );
        assert_eq!(uint256(&big, "x").ok(), Some([0xff; 32]));
        let small = Value::String("258".into());
        let mut expected = [0u8; 32];
        expected[0] = 2;
        expected[1] = 1;
        assert_eq!(uint256(&small, "x").ok(), Some(expected));
        let over = Value::String(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936".into(),
        );
        assert!(uint256(&over, "x").is_err());
    }

    #[test]
    fn a_list_longer_than_its_limit_is_refused() {
        let element = |_: &Value| Ok([1u8; 32]);
        let list = |n| Value::Array(vec![Value::Null; n]);
        assert!(progressive_list(&list(16), Some(16), "w", element).is_ok());
        assert!(matches!(
            progressive_list(&list(17), Some(16), "w", element),
            Err(Bad(_))
        ));
        assert!(progressive_list(&list(17), None, "w", element).is_ok());
        // The limit bounds the length only: the root is the same as without it.
        assert_eq!(
            progressive_list(&list(16), Some(16), "w", element).ok(),
            progressive_list(&list(16), None, "w", element).ok()
        );
    }
}
