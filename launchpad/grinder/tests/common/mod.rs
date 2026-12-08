//! Shared helpers: deterministic random bytes and slow reference implementations built on ed25519-dalek.
#![allow(dead_code)]

use qbit_grind::b58;
use qbit_grind::keygen::counter_seed;
use sha2::{Digest, Sha256};

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn hex32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// 32 deterministic pseudo-random bytes: SHA-256(tag || i).
pub fn rand32(tag: &str, i: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(i.to_be_bytes());
    h.finalize().into()
}

/// Public key of a seed through ed25519-dalek, the independent implementation.
pub fn dalek_pubkey(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Mint (public key bytes) for (entropy, n) through sha2 hasher API and ed25519-dalek.
pub fn dalek_mint(entropy: &[u8; 32], n: u64) -> [u8; 32] {
    dalek_pubkey(&counter_seed(entropy, n))
}

/// Smallest n < limit whose mint, fully base58 encoded, ends with `suffix`. Slow on purpose.
pub fn naive_min(entropy: &[u8; 32], suffix: &str, limit: u64) -> Option<u64> {
    (0..limit).find(|&n| b58::encode(&dalek_mint(entropy, n)).ends_with(suffix))
}

/// Debug builds run the field code unoptimised: shrink the loops there.
pub fn scale(release: u64, debug: u64) -> u64 {
    if cfg!(debug_assertions) {
        debug
    } else {
        release
    }
}
