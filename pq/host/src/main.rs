//! The host's side of XMSS Bench, on the reference code (leanVM's lean_xmss):
//!   key SEED FIRST LAST            P, SK.prf and root of the TEST key of SEED over leaves FIRST..=LAST
//!   search P ROOT E M R0 [all]     the least c whose randomizer R0 + c makes M's digest at E a codeword,
//!                                  the search's time in us, with `all` how many c below 2^21 do (else -1),
//!                                  and the second least such c
//!   vrf SEED FIRST LAST I SECRET   whether SECRET is secret I of the TEST leanVRF key of SEED over slots
//!                                  FIRST..=LAST: equal to the reference's, and its proof verifies
//!   gen K                          seconds to build a pruned leanXMSS key over 2^K leaves, then a leanVRF
//!                                  key over 2^K slots, on one thread
//!   check SEED FIRST LAST E M PART the device's part (R | 72 chain values) with the reference path:
//!                                  whether it verifies, and whether it is the reference signer's own
//! Values in hex. A test tool: the seed is given on the command line.
use lean_xmss::internals::{codeword, key_values, message_digest, pk_root, sig_path};
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, SIG_SIZE, sign, verify,
};
use std::time::Instant;

fn unhex<const L: usize>(s: &str) -> [u8; L] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{} bytes, not {L}", v.len()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// (r + c) mod 2^144, big endian: the device's sum.
fn plus(r: &[u8; 18], c: u64) -> [u8; 18] {
    let mut out = *r;
    let mut carry = c as u128;
    for k in (0..18).rev() {
        let s = out[k] as u128 + (carry & 0xFF);
        out[k] = s as u8;
        carry = (carry >> 8) + (s >> 8);
    }
    out
}

fn key(seed: &[u8; 32], first: u32, last: u32) -> LeanXmssExpandedSecretKey {
    LeanXmssExpandedSecretKey::pruned(seed, first..=last).expect("a range")
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "key" => {
            let seed = unhex::<32>(&a[2]);
            let (first, last) = (a[3].parse().unwrap(), a[4].parse().unwrap());
            let (pp, prf) = key_values(&seed, &(first..=last));
            let pk = key(&seed, first, last).public_key();
            println!(
                "{} {} {} {}",
                hex(&pp),
                hex(&prf),
                hex(pk_root(&pk)),
                hex(&pk.to_bytes())
            );
        }
        "search" => {
            let (pp, root) = (unhex::<18>(&a[2]), unhex::<18>(&a[3]));
            let e: u32 = a[4].parse().unwrap();
            let (m, r0) = (unhex::<36>(&a[5]), unhex::<18>(&a[6]));
            let t = Instant::now();
            let least = (0u64..1 << 32)
                .find(|&c| codeword(&message_digest(&plus(&r0, c), &pp, &root, e, &m)).is_some());
            let took = t.elapsed().as_micros();
            let all = if a.get(7).map(String::as_str) == Some("all") {
                (0u64..1 << 21)
                    .filter(|&c| {
                        codeword(&message_digest(&plus(&r0, c), &pp, &root, e, &m)).is_some()
                    })
                    .count() as i64
            } else {
                -1
            };
            let least = least.expect("a codeword");
            let second = (least + 1..1 << 32)
                .find(|&c| codeword(&message_digest(&plus(&r0, c), &pp, &root, e, &m)).is_some())
                .expect("a second codeword");
            println!("{least} {took} {all} {second}");
        }
        "check" => {
            let seed = unhex::<32>(&a[2]);
            let (first, last): (u32, u32) = (a[3].parse().unwrap(), a[4].parse().unwrap());
            let e: u32 = a[5].parse().unwrap();
            let m = unhex::<36>(&a[6]);
            let part = unhex::<1314>(&a[7]);
            let sk = key(&seed, first, last);
            let pk: LeanXmssPublicKey = sk.public_key();
            let reference = sign(&sk, &m, e);
            let mut bytes = Vec::with_capacity(SIG_SIZE);
            bytes.extend_from_slice(&e.to_le_bytes());
            bytes.extend_from_slice(&part);
            bytes.extend_from_slice(sig_path(&reference).as_flattened());
            let sig = LeanXmssSignature::from_bytes(&bytes.try_into().unwrap());
            let ok = verify(&pk, &m, &sig);
            let same = sig.to_bytes() == reference.to_bytes();
            println!(
                "{} {}",
                if ok { "verifies" } else { "FAILS" },
                if same { "same" } else { "other" }
            );
        }
        "vrf" => {
            let seed = unhex::<32>(&a[2]);
            let (first, last): (u32, u32) = (a[3].parse().unwrap(), a[4].parse().unwrap());
            let i: u32 = a[5].parse().unwrap();
            let secret = unhex::<36>(&a[6]);
            let key = lean_vrf::VrfKey::pruned(seed, first..=last).expect("a range");
            let mut proof = key.proof(i).expect("a slot of the key");
            let same = proof[0] == secret;
            proof[0] = secret;
            let ok = lean_vrf::verify_vrf_proof(&key.root(), i as u64, &proof);
            println!(
                "{} {}",
                if ok { "verifies" } else { "FAILS" },
                if same { "same" } else { "other" }
            );
        }
        "gen" => {
            let k: u32 = a[2].parse().unwrap();
            let last = (1u32 << k) - 1;
            let t = Instant::now();
            let sk = key(&[7; 32], 0, last);
            let xmss = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let vrf = lean_vrf::VrfKey::pruned([9; 32], 0..=last).expect("a range");
            let vrf_took = t.elapsed().as_secs_f64();
            println!(
                "{xmss:.3} {vrf_took:.3} {} {}",
                hex(&sk.public_key().to_bytes()[..4]),
                hex(&vrf.root()[..4])
            );
        }
        _ => panic!("key | search | check | vrf | gen"),
    }
}
