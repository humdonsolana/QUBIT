//! Base58 (Bitcoin and Solana alphabet) suffix test for 32-byte public keys, without encoding every key.
//!
//! Claim: for any 32-byte string P, let N be P read as a big-endian integer and L the suffix length
//! (1 to 10). Then base58(P) ends with suffix S exactly when N mod 58^L equals val(S), where val(S) is S
//! read as an L-digit base-58 number.
//!
//! Proof. base58(P) is the base-58 digits of N, most significant first, with one extra '1' (digit 0)
//! per leading zero byte of P. Leading zero digits do not change the value, so the whole string,
//! read as a base-58 number, is N. The last L digits of a base-58 number are its value mod 58^L.
//! The string always has at least 32 characters (a leading zero byte gives a '1', and the k bytes after
//! the zero bytes need at least k digits), so there are always L digits to read. A string of L digits
//! maps one to one to a value in 0..58^L, so equal residues mean equal last L characters. QED.

pub const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Longest suffix: 58^10 < 2^63, so residues stay in u64.
pub const MAX_SUFFIX: usize = 10;

/// Full base58 encoding, the same algorithm as `b58encode` in src/verify.py. Allocates: for confirming hits only.
pub fn encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1); // least significant first
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    out
}

/// A base58 suffix and the integers that test for it quickly.
#[derive(Clone, Debug)]
pub struct Suffix {
    text: String,
    modulus: u64,
    target: u64,
    low_mask: u8,
    low_target: u8,
}

impl Suffix {
    pub fn parse(text: &str) -> Result<Suffix, String> {
        if text.is_empty() || text.len() > MAX_SUFFIX {
            return Err(format!(
                "suffix must be 1 to {MAX_SUFFIX} characters, got {}",
                text.len()
            ));
        }
        let (mut modulus, mut target) = (1u64, 0u64);
        for c in text.bytes() {
            let digit = ALPHABET.iter().position(|&a| a == c).ok_or_else(|| {
                format!(
                    "suffix character {:?} is not in the base58 alphabet",
                    c as char
                )
            })?;
            modulus *= 58;
            target = target * 58 + digit as u64;
        }
        // 58^L = 2^L * 29^L, so N mod 58^L == target forces N mod 2^k == target mod 2^k for k <= L. The last
        // byte of N is the last byte of the key, whose bit 7 is the parity of x; only bits 0..=6 come from y.
        let k = text.len().min(7);
        let low_mask = ((1u16 << k) - 1) as u8;
        Ok(Suffix {
            text: text.to_owned(),
            modulus,
            target,
            low_mask,
            low_target: (target as u8) & low_mask,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Necessary condition from the top byte of canonical y alone (the sign bit is not needed).
    #[inline(always)]
    pub fn low_bits_ok(&self, y_top_byte: u8) -> bool {
        y_top_byte & self.low_mask == self.low_target
    }

    /// N mod 58^L == val(suffix), the exact test, for a 32-byte key.
    pub fn residue_matches(&self, key: &[u8; 32]) -> bool {
        let m = self.modulus as u128;
        let mut r: u128 = 0;
        for word in key.chunks_exact(8) {
            r = ((r << 64) | u64::from_be_bytes(word.try_into().unwrap()) as u128) % m;
        }
        r as u64 == self.target
    }

    /// Slow definition of the test: encode the whole key and compare the tail.
    pub fn encoded_matches(&self, key: &[u8; 32]) -> bool {
        encode(key).ends_with(&self.text)
    }
}
