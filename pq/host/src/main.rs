//! The host's side of XMSS Bench, on the reference code (leanVM's lean_xmss):
//!   key SEED FIRST LAST            P, SK.prf and root of the TEST key of SEED over leaves FIRST..=LAST
//!   search P ROOT E M R0 [all]     the least c whose randomizer R0 + c makes M's digest at E a codeword,
//!                                  the search's time in us, with `all` how many c below 2^21 do (else -1),
//!                                  the second least such c, and how many digits of the least's codeword
//!                                  are 3; on every thread
//!   fill SEED FIRST LAST E M PART  the device's part with the chains whose digit is 3 left out, put back
//!                                  together: R | 80 chain values. The chain ends come from the key, as the
//!                                  computer that made it would hand them over
//!   check SEED FIRST LAST E M PART the device's whole part (R | 80 chain values) with the reference path:
//!                                  whether it verifies, and whether it is the reference signer's own
//!   vrf SEED FIRST LAST I SECRET   whether SECRET is secret I of the TEST leanVRF key of SEED over slots
//!                                  FIRST..=LAST: equal to the reference's, and its proof verifies
//!   gen K                          seconds to build a pruned leanXMSS key over 2^K leaves, then a leanVRF
//!                                  key over 2^K slots, on one thread
//!   subtrees K                     whether the nodes 2^10 leaves up that `full` computes are the reference's,
//!                                  over the pruned key of 2^K leaves, and the time on every thread
//!   full SEED FILE                 the specification's key, every one of the 2^32 leaves, on every thread:
//!                                  the 2^22 nodes 2^10 leaves up go to FILE as they are made (a run cut
//!                                  short goes on from there), then the root, the key loaded by the
//!                                  reference code from them, and signatures at leaves across the tree
//!   serve                          the commands above, one per line on stdin, each answer on one line
//! Values in hex. A test tool: the seed is given on the command line.
use keccak256::{hash_many, shake256_many};
use lean_vrf::VRF_VALUE_LEN;
use lean_xmss::internals::{
    ADRS_LEN, ADRS_WOTS_PRF, Digest, N, PublicParam, V, adrs, chain_adrs, chain_ends, codeword,
    key_values, message_digest, node, pk_root, sig_chain_values, sig_path, sig_randomizer,
    wots_pk_adrs,
};
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, MESSAGE_LEN, Message,
    PUB_KEY_SIZE, SIG_SIZE, sign, verify,
};
use std::collections::HashMap;
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::time::Instant;

const CACHED_LEVEL: usize = 10;

fn unhex<const L: usize>(s: &str) -> [u8; L] {
    unhex_vec(s)
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{} bytes, not {L}", v.len()))
}

fn unhex_vec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The device's part: the randomizer, then every chain value.
const PART_LEN: usize = N + V * N;

/// (r + c) mod 2^(8 N), big endian: the device's sum.
fn plus(r: &Digest, c: u64) -> Digest {
    let mut out = *r;
    let mut carry = c as u128;
    for k in (0..N).rev() {
        let s = out[k] as u128 + (carry & 0xFF);
        out[k] = s as u8;
        carry = (carry >> 8) + (s >> 8);
    }
    out
}

fn threads() -> u64 {
    std::thread::available_parallelism().map_or(1, |n| n.get() as u64)
}

/// The least c from `from` whose randomizer makes a codeword, in rounds of one block per thread.
fn least_from(
    pp: &PublicParam,
    root: &Digest,
    e: u32,
    m: &Message,
    r0: &Digest,
    from: u64,
) -> Option<u64> {
    const BLOCK: u64 = 4096;
    let t = threads();
    let mut base = from;
    while base < 1 << 32 {
        let found = std::thread::scope(|s| {
            let parts: Vec<_> = (0..t)
                .map(|k| {
                    let lo = base + k * BLOCK;
                    let hi = (lo + BLOCK).min(1 << 32);
                    s.spawn(move || {
                        (lo..hi).find(|&c| {
                            codeword(&message_digest(&plus(r0, c), pp, root, e, m)).is_some()
                        })
                    })
                })
                .collect();
            parts.into_iter().filter_map(|p| p.join().unwrap()).min()
        });
        if found.is_some() {
            return found;
        }
        base += t * BLOCK;
    }
    None
}

/// How many c below 2^21 make a codeword.
fn admissible(pp: &PublicParam, root: &Digest, e: u32, m: &Message, r0: &Digest) -> usize {
    let t = threads();
    let size = (1u64 << 21).div_ceil(t);
    std::thread::scope(|s| {
        let parts: Vec<_> = (0..t)
            .map(|k| {
                let (lo, hi) = (k * size, ((k + 1) * size).min(1 << 21));
                s.spawn(move || {
                    (lo..hi)
                        .filter(|&c| {
                            codeword(&message_digest(&plus(r0, c), pp, root, e, m)).is_some()
                        })
                        .count()
                })
            })
            .collect();
        parts.into_iter().map(|p| p.join().unwrap()).sum()
    })
}

/// The node 2^10 leaves up over leaves `j 2^10 ..`, as lean_xmss's tree computes it, through the same
/// batched hashes: the chains' starts, three steps of every chain, the one-time public keys, ten levels.
fn subtree_root(pp: &PublicParam, seed: &[u8; 32], j: u32) -> Digest {
    const LEAVES: usize = 1 << CACHED_LEVEL;
    let first = j << CACHED_LEVEL;
    let truncate = |out: &[u8]| -> Vec<Digest> {
        out.chunks(32).map(|h| h[..N].try_into().unwrap()).collect()
    };
    let len = N + ADRS_LEN + 32;
    let mut data = Vec::with_capacity(LEAVES * len);
    for k in 0..LEAVES as u32 {
        data.extend_from_slice(pp);
        data.extend_from_slice(&adrs(ADRS_WOTS_PRF, first + k, 0, 0));
        data.extend_from_slice(seed);
    }
    let mut starts = vec![0u8; LEAVES * V * N];
    shake256_many(&data, len, &mut starts, V * N);
    let mut values: Vec<Digest> = starts.chunks(N).map(|c| c.try_into().unwrap()).collect();
    let len = N + ADRS_LEN + N;
    for from in 0..3 {
        let mut data = Vec::with_capacity(values.len() * len);
        for (k, value) in values.iter().enumerate() {
            data.extend_from_slice(pp);
            data.extend_from_slice(&chain_adrs(first + (k / V) as u32, k % V, from));
            data.extend_from_slice(value);
        }
        let mut out = vec![0u8; values.len() * 32];
        hash_many(&data, len, &mut out);
        values = truncate(&out);
    }
    let len = N + ADRS_LEN + V * N;
    let mut data = Vec::with_capacity(LEAVES * len);
    for k in 0..LEAVES {
        data.extend_from_slice(pp);
        data.extend_from_slice(&wots_pk_adrs(first + k as u32));
        data.extend_from_slice(values[k * V..(k + 1) * V].as_flattened());
    }
    let mut out = vec![0u8; LEAVES * 32];
    hash_many(&data, len, &mut out);
    let mut level = truncate(&out);
    for l in 1..=CACHED_LEVEL {
        let above = first >> l;
        level = level
            .chunks(2)
            .enumerate()
            .map(|(t, pair)| node(pp, l, above + t as u32, &[pair[0], pair[1]]))
            .collect();
    }
    level[0]
}

/// `subtree_root` for each j of `js`, on every thread, in order.
fn subtree_roots(pp: &PublicParam, seed: &[u8; 32], js: std::ops::Range<u32>) -> Vec<Digest> {
    let t = threads() as u32;
    let size = (js.end - js.start).div_ceil(t);
    std::thread::scope(|s| {
        let parts: Vec<_> = (0..t)
            .map(|k| {
                let lo = js.start + k * size;
                let hi = (lo + size).min(js.end);
                s.spawn(move || {
                    (lo..hi)
                        .map(|j| subtree_root(pp, seed, j))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    })
}

fn key(seed: &[u8; 32], first: u32, last: u32) -> LeanXmssExpandedSecretKey {
    LeanXmssExpandedSecretKey::pruned(seed, first..=last).expect("a range")
}

struct Keys(HashMap<([u8; 32], u32, u32), LeanXmssExpandedSecretKey>);

impl Keys {
    fn get(&mut self, seed: &[u8; 32], first: u32, last: u32) -> &LeanXmssExpandedSecretKey {
        self.0
            .entry((*seed, first, last))
            .or_insert_with(|| key(seed, first, last))
    }
}

fn full(seed: &[u8; 32], file: &str) -> String {
    const NODES: u32 = 1 << (32 - CACHED_LEVEL);
    const ROUND: u32 = 1 << 12;
    let (pp, _) = key_values(seed, &(0..=u32::MAX));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(file)
        .expect("the nodes' file");
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).unwrap();
    let kept = (bytes.len() / (N * ROUND as usize) * ROUND as usize) as u32;
    bytes.truncate(kept as usize * N);
    f.set_len(bytes.len() as u64).unwrap();
    f.seek(SeekFrom::End(0)).unwrap();
    eprintln!("{} nodes already in {file}", kept);
    let t = Instant::now();
    let mut j = kept;
    while j < NODES {
        let nodes = subtree_roots(&pp, seed, j..j + ROUND);
        f.write_all(nodes.as_flattened()).unwrap();
        f.sync_data().unwrap();
        bytes.extend_from_slice(nodes.as_flattened());
        j += ROUND;
        if j.is_multiple_of(ROUND * 64) {
            let done = (j - kept) as f64 / (NODES - kept) as f64;
            let took = t.elapsed().as_secs_f64();
            eprintln!(
                "{j} of {NODES} nodes, {took:.0} s for this run, about {:.0} s left",
                took / done * (1.0 - done)
            );
        }
    }
    let lower = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut level: Vec<Digest> = bytes.chunks(N).map(|c| c.try_into().unwrap()).collect();
    for l in CACHED_LEVEL + 1..=32 {
        level = level
            .chunks(2)
            .enumerate()
            .map(|(k, pair)| node(&pp, l, k as u32, &[pair[0], pair[1]]))
            .collect();
    }
    let root = level[0];
    let upper = t.elapsed().as_secs_f64();
    let mut pk_bytes = [0u8; PUB_KEY_SIZE];
    pk_bytes[..N].copy_from_slice(&root);
    pk_bytes[N..].copy_from_slice(&pp);
    let pk = LeanXmssPublicKey::from_bytes(&pk_bytes);
    let t = Instant::now();
    let mut cache = [0u32.to_le_bytes(), u32::MAX.to_le_bytes()].concat();
    cache.extend_from_slice(&bytes);
    let sk = LeanXmssExpandedSecretKey::from_cache_bytes(seed, &pk, &cache)
        .expect("the reference loads the nodes");
    let load = t.elapsed().as_secs_f64();
    // Leaves across the tree: the first and last, and one in each of 62 ranges between.
    let leaves: Vec<u32> = (0..64u64)
        .map(|k| ((k * (u32::MAX as u64)) / 63) as u32)
        .collect();
    let mut ok = 0;
    for (k, &e) in leaves.iter().enumerate() {
        let m = [k as u8; MESSAGE_LEN];
        let sig = sign(&sk, &m, e);
        ok += verify(&pk, &m, &sig) as usize;
    }
    format!(
        "root {} pk {} lower {lower:.0} s upper {upper:.1} s load {load:.1} s signatures {ok}/{} verify",
        hex(&root),
        hex(&pk.to_bytes()),
        leaves.len()
    )
}

fn run(a: &[String], keys: &mut Keys) -> String {
    match a[0].as_str() {
        "key" => {
            let seed = unhex::<32>(&a[1]);
            let (first, last) = (a[2].parse().unwrap(), a[3].parse().unwrap());
            let (pp, prf) = key_values(&seed, &(first..=last));
            let pk = keys.get(&seed, first, last).public_key();
            format!(
                "{} {} {} {}",
                hex(&pp),
                hex(&prf),
                hex(pk_root(&pk)),
                hex(&pk.to_bytes())
            )
        }
        "search" => {
            let (pp, root) = (unhex::<N>(&a[1]), unhex::<N>(&a[2]));
            let e: u32 = a[3].parse().unwrap();
            let (m, r0) = (unhex::<MESSAGE_LEN>(&a[4]), unhex::<N>(&a[5]));
            let t = Instant::now();
            let least = least_from(&pp, &root, e, &m, &r0, 0).expect("a codeword");
            let took = t.elapsed().as_micros();
            let all = if a.get(6).map(String::as_str) == Some("all") {
                admissible(&pp, &root, e, &m, &r0) as i64
            } else {
                -1
            };
            let second = least_from(&pp, &root, e, &m, &r0, least + 1).expect("a second codeword");
            let x = codeword(&message_digest(&plus(&r0, least), &pp, &root, e, &m)).unwrap();
            let threes = x.iter().filter(|&&d| d == 3).count();
            format!("{least} {took} {all} {second} {threes}")
        }
        "fill" => {
            let seed = unhex::<32>(&a[1]);
            let (first, last): (u32, u32) = (a[2].parse().unwrap(), a[3].parse().unwrap());
            let e: u32 = a[4].parse().unwrap();
            let m = unhex::<MESSAGE_LEN>(&a[5]);
            let part = unhex_vec(&a[6]);
            let sk = keys.get(&seed, first, last);
            let pk = sk.public_key();
            let (pp, root) = (key_values(&seed, &(first..=last)).0, *pk_root(&pk));
            // The chain ends of leaf e: from any signature at e, here the reference's.
            let reference = sign(sk, &m, e);
            let x_ref = codeword(&message_digest(
                sig_randomizer(&reference),
                &pp,
                &root,
                e,
                &m,
            ))
            .unwrap();
            let ends = chain_ends(&pp, e, &x_ref, sig_chain_values(&reference));
            let r: [u8; N] = part[..N].try_into().unwrap();
            let Some(x) = codeword(&message_digest(&r, &pp, &root, e, &m)) else {
                return "not-a-codeword".into();
            };
            let mut values = part[N..].chunks(N);
            let mut out = r.to_vec();
            for i in 0..V {
                if x[i] == 3 {
                    out.extend_from_slice(&ends[i]);
                } else {
                    out.extend_from_slice(values.next().expect("a value per digit below 3"));
                }
            }
            assert!(
                values.next().is_none(),
                "no value past the last digit below 3"
            );
            hex(&out)
        }
        "check" => {
            let seed = unhex::<32>(&a[1]);
            let (first, last): (u32, u32) = (a[2].parse().unwrap(), a[3].parse().unwrap());
            let e: u32 = a[4].parse().unwrap();
            let m = unhex::<MESSAGE_LEN>(&a[5]);
            let part = unhex::<PART_LEN>(&a[6]);
            let sk = keys.get(&seed, first, last);
            let pk: LeanXmssPublicKey = sk.public_key();
            let reference = sign(sk, &m, e);
            let mut bytes = Vec::with_capacity(SIG_SIZE);
            bytes.extend_from_slice(&e.to_le_bytes());
            bytes.extend_from_slice(&part);
            bytes.extend_from_slice(sig_path(&reference).as_flattened());
            let sig = LeanXmssSignature::from_bytes(&bytes.try_into().unwrap());
            let ok = verify(&pk, &m, &sig);
            let same = sig.to_bytes() == reference.to_bytes();
            format!(
                "{} {}",
                if ok { "verifies" } else { "FAILS" },
                if same { "same" } else { "other" }
            )
        }
        "vrf" => {
            let seed = unhex::<32>(&a[1]);
            let (first, last): (u32, u32) = (a[2].parse().unwrap(), a[3].parse().unwrap());
            let i: u32 = a[4].parse().unwrap();
            let secret = unhex::<VRF_VALUE_LEN>(&a[5]);
            let key = lean_vrf::VrfKey::pruned(seed, first..=last).expect("a range");
            let mut proof = key.proof(i).expect("a slot of the key");
            let same = proof[0] == secret;
            proof[0] = secret;
            let ok = lean_vrf::verify_vrf_proof(&key.root(), i as u64, &proof);
            format!(
                "{} {}",
                if ok { "verifies" } else { "FAILS" },
                if same { "same" } else { "other" }
            )
        }
        "gen" => {
            let k: u32 = a[1].parse().unwrap();
            let last = (1u32 << k) - 1;
            let t = Instant::now();
            let sk = key(&[7; 32], 0, last);
            let xmss = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let vrf = lean_vrf::VrfKey::pruned([9; 32], 0..=last).expect("a range");
            let vrf_took = t.elapsed().as_secs_f64();
            format!(
                "{xmss:.3} {vrf_took:.3} {} {}",
                hex(&sk.public_key().to_bytes()[..4]),
                hex(&vrf.root()[..4])
            )
        }
        "subtrees" => {
            let k: u32 = a[1].parse().unwrap();
            let seed = [7u8; 32];
            let last = (1u32 << k) - 1;
            let t = Instant::now();
            let reference = key(&seed, 0, last);
            let one_thread = t.elapsed().as_secs_f64();
            let (pp, _) = key_values(&seed, &(0..=last));
            let t = Instant::now();
            let ours = subtree_roots(&pp, &seed, 0..1 << (k - CACHED_LEVEL as u32));
            let every = t.elapsed().as_secs_f64();
            let same = reference.cache_to_bytes()[8..] == *ours.as_flattened();
            format!(
                "{} nodes {} reference {one_thread:.3} s, every thread ({}) {every:.3} s",
                ours.len(),
                if same { "same" } else { "DIFFER" },
                threads()
            )
        }
        "full" => full(&unhex::<32>(&a[1]), &a[2]),
        _ => panic!("key | search | fill | check | vrf | gen | subtrees | full | serve"),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut keys = Keys(HashMap::new());
    if a.first().map(String::as_str) == Some("serve") {
        let stdout = std::io::stdout();
        for line in std::io::stdin().lock().lines() {
            let args: Vec<String> = line.unwrap().split_whitespace().map(String::from).collect();
            if args.is_empty() {
                continue;
            }
            let answer = run(&args, &mut keys);
            let mut out = stdout.lock();
            writeln!(out, "{answer}").unwrap();
            out.flush().unwrap();
        }
        return;
    }
    println!("{}", run(&a, &mut keys));
}
