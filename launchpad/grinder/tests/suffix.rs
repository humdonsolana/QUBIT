//! The base58 suffix test (value mod 58^L) against full base58 encoding.

mod common;

use common::*;
use qbit_grind::b58::{encode, Suffix, ALPHABET, MAX_SUFFIX};

#[test]
fn encode_known_addresses() {
    // Decoded and re-encoded with b58encode from src/verify.py.
    let cases = [
        (
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9",
        ),
        (
            "SysvarRent111111111111111111111111111111111",
            "06a7d517192c5c51218cc94c3d4af17f58daee089ba1fd44e3dbd98a00000000",
        ),
        (
            "11111111111111111111111111111111",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "So11111111111111111111111111111111111111112",
            "069b8857feab8184fb687f634618c035dac439dc1aeb3b5598a0f00000000001",
        ),
        (
            "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
            "8c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859",
        ),
    ];
    for (text, bytes) in cases {
        assert_eq!(encode(&hex32(bytes)), text);
    }
}

#[test]
fn qbit_target_is_9482181() {
    // q=48 b=34 i=41 t=51 in the alphabet: 48*58^3 + 34*58^2 + 41*58 + 51
    let s = Suffix::parse("qbit").unwrap();
    // Build a key whose big-endian value is 58^4 * 7 + 9482181 and check it is accepted.
    let mut key = [0u8; 32];
    let n: u64 = 7 * 58u64.pow(4) + 9_482_181;
    key[24..].copy_from_slice(&n.to_be_bytes());
    assert!(s.residue_matches(&key));
    assert!(encode(&key).ends_with("qbit"));
    key[31] ^= 1;
    assert!(!s.residue_matches(&key));
    assert!(!encode(&key).ends_with("qbit"));
}

#[test]
fn rejects_bad_suffixes() {
    for bad in ["", "0", "O", "I", "l", "qb it", "qbit!", "abcdefghijk"] {
        assert!(Suffix::parse(bad).is_err(), "{bad:?}");
    }
    assert!(Suffix::parse("abcdefghij").is_ok());
    assert_eq!(MAX_SUFFIX, 10);
}

fn check_key(key: &[u8; 32]) {
    let full = encode(key);
    for len in 1..=MAX_SUFFIX {
        let tail = &full[full.len() - len..];
        let s = Suffix::parse(tail).unwrap();
        assert!(s.residue_matches(key), "tail {tail} of {full}");
        assert!(s.low_bits_ok(key[31]), "low bits, tail {tail} of {full}");
        assert!(s.encoded_matches(key));
        // change the last character to any other: must not match
        let last = tail.as_bytes()[len - 1];
        let other = ALPHABET[(ALPHABET.iter().position(|&c| c == last).unwrap() + 1) % 58] as char;
        let wrong = format!("{}{}", &tail[..len - 1], other);
        let w = Suffix::parse(&wrong).unwrap();
        assert!(!w.residue_matches(key), "wrong tail {wrong} of {full}");
        assert!(!encode(key).ends_with(&wrong));
        // change the first character: must not match
        let first = tail.as_bytes()[0];
        let other = ALPHABET[(ALPHABET.iter().position(|&c| c == first).unwrap() + 7) % 58] as char;
        let wrong = format!("{}{}", other, &tail[1..]);
        assert!(
            !Suffix::parse(&wrong).unwrap().residue_matches(key),
            "wrong head {wrong} of {full}"
        );
    }
}

#[test]
fn residue_equals_encoding_for_random_keys() {
    for i in 0..scale(100_000, 2_000) {
        check_key(&rand32("b58-random", i));
    }
}

#[test]
fn residue_equals_encoding_with_leading_zero_bytes() {
    for zeros in 0..=32usize {
        for i in 0..scale(300, 20) {
            let mut key = rand32("b58-zeros", i * 100 + zeros as u64);
            key[..zeros].fill(0);
            if zeros < 32 && i % 2 == 0 {
                key[zeros] = 1 + (key[zeros] % 3); // tiny leading byte
            }
            check_key(&key);
        }
    }
}

#[test]
fn residue_equals_encoding_for_tiny_values() {
    // N below and around 58^L, where the string is mostly leading '1's.
    let m4 = 58u64.pow(4);
    let mut values: Vec<u64> = (0..300).collect();
    for base in [
        57u64,
        58,
        58 * 58,
        58u64.pow(3),
        m4,
        58u64.pow(5),
        58u64.pow(10),
    ] {
        values.extend([base - 1, base, base + 1]);
    }
    for v in values {
        let mut key = [0u8; 32];
        key[24..].copy_from_slice(&v.to_be_bytes());
        check_key(&key);
        let mut key = [0xffu8; 32];
        key[24..].copy_from_slice(&v.to_be_bytes());
        check_key(&key);
    }
    check_key(&[0u8; 32]);
    check_key(&[0xffu8; 32]);
}
