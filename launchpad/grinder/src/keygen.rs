//! The published derivation rule, one counter at a time:
//! seed = SHA-256(entropy || n as 8 bytes big endian); key = ed25519 from seed (RFC 8032 section 5.1.5).

use sha2::block_api::{compress256, compress512};
use sha2::{Digest, Sha256, Sha512};

use crate::ed::{compress, mul_base, Table};

const H256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const H512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// RFC 8032 pruning of the low 32 bytes of SHA-512(seed), as a little-endian 4 x u64 scalar below 2^255.
#[inline(always)]
fn clamp(mut a: [u64; 4]) -> [u64; 4] {
    a[0] &= !7;
    a[3] &= !(1 << 63);
    a[3] |= 1 << 62;
    a
}

/// Hashes without allocation: both messages fit one block, so the padded blocks are prebuilt and only
/// the 8 counter bytes change between calls.
pub struct SeedGen {
    block256: [u8; 64],
    block512: [u8; 128],
}

impl SeedGen {
    pub fn new(entropy: &[u8; 32]) -> SeedGen {
        let mut block256 = [0u8; 64];
        block256[..32].copy_from_slice(entropy);
        block256[40] = 0x80;
        block256[56..].copy_from_slice(&(40u64 * 8).to_be_bytes());
        let mut block512 = [0u8; 128];
        block512[32] = 0x80;
        block512[112..].copy_from_slice(&(32u128 * 8).to_be_bytes());
        SeedGen { block256, block512 }
    }

    /// SHA-256(entropy || n.to_be_bytes()).
    #[inline(always)]
    pub fn seed(&mut self, n: u64) -> [u8; 32] {
        self.block256[32..40].copy_from_slice(&n.to_be_bytes());
        let mut st = H256;
        compress256(&mut st, core::slice::from_ref(&self.block256));
        let mut seed = [0u8; 32];
        for (chunk, word) in seed.chunks_exact_mut(4).zip(st) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        seed
    }

    /// Clamped secret scalar for counter n: low 32 bytes of SHA-512(seed), pruned, little endian.
    #[inline(always)]
    pub fn scalar(&mut self, n: u64) -> [u64; 4] {
        let seed = self.seed(n);
        self.block512[..32].copy_from_slice(&seed);
        let mut st = H512;
        compress512(&mut st, core::slice::from_ref(&self.block512));
        clamp([
            st[0].swap_bytes(),
            st[1].swap_bytes(),
            st[2].swap_bytes(),
            st[3].swap_bytes(),
        ])
    }
}

/// Reference path through the sha2 hasher API (no prebuilt blocks): SHA-256(entropy || n as 8 bytes big endian).
pub fn counter_seed(entropy: &[u8; 32], n: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(entropy);
    h.update(n.to_be_bytes());
    h.finalize().into()
}

/// Reference path through the sha2 hasher API: the clamped scalar for a 32-byte ed25519 seed.
pub fn scalar_from_seed(seed: &[u8; 32]) -> [u64; 4] {
    let h = Sha512::digest(seed);
    let mut a = [0u64; 4];
    for (limb, chunk) in a.iter_mut().zip(h[..32].chunks_exact(8)) {
        *limb = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    clamp(a)
}

/// ed25519 public key of a 32-byte seed (RFC 8032 section 5.1.5), one key, nothing batched.
pub fn pubkey_from_seed(table: &Table, seed: &[u8; 32]) -> [u8; 32] {
    compress(&mul_base(table, &scalar_from_seed(seed)))
}
