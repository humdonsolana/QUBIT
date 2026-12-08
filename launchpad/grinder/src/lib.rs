//! Fast search for the smallest QUBIT launchpad counter whose mint ends with a base58 suffix.
//!
//! The rule (sealed on chain, see launchpad/RULE.md and src/verify.py):
//!   seed = SHA-256(entropy || n as 8 bytes big endian), key = ed25519 from seed (RFC 8032),
//!   mint = base58(public key), n = smallest counter from 0 whose mint ends with "qbit".

pub mod b58;
pub mod ed;
pub mod fe;
pub mod keygen;
pub mod search;

pub use b58::Suffix;
pub use ed::Table;
pub use search::{find_min, Exhausted, Outcome, Scanner, DEFAULT_BLOCK};

/// Parse 64 hex characters (either case) into 32 bytes.
pub fn parse_hex32(text: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", bytes.len()));
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("{:?} is not a hex digit", c as char)),
    };
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Ok(out)
}

/// Cheap startup check that the build computes what RFC 8032 and the sha2 hasher say.
pub fn self_test(table: &Table) -> Result<(), String> {
    // RFC 8032 section 7.1, TEST 1.
    let seed = parse_hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")?;
    let public = parse_hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?;
    if keygen::pubkey_from_seed(table, &seed) != public {
        return Err("RFC 8032 test vector 1 fails".into());
    }
    // The prebuilt SHA blocks agree with the plain hasher.
    let entropy = parse_hex32("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")?;
    let mut gen = keygen::SeedGen::new(&entropy);
    for n in [0u64, 1, 255, 256, 0x0102030405060708, u64::MAX] {
        if gen.seed(n) != keygen::counter_seed(&entropy, n) {
            return Err(format!("seed hashing disagrees with sha2 at n = {n}"));
        }
        if gen.scalar(n) != keygen::scalar_from_seed(&keygen::counter_seed(&entropy, n)) {
            return Err(format!("scalar hashing disagrees with sha2 at n = {n}"));
        }
    }
    Ok(())
}
