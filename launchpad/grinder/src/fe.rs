//! Arithmetic in GF(2^255 - 19), radix 2^51, on top of the formally verified code in fiat-crypto.
//!
//! fiat-crypto types every element by its limb bound. `Fe` is tight (limbs about 2^51), `Loose` is
//! what an add or sub produces (limbs up to 1.5 * 2^52). A multiplication takes loose inputs and
//! returns a tight output, so the compiler enforces the bound discipline for every expression.

use fiat_crypto::curve25519_64 as f;

pub use f::fiat_25519_loose_field_element as Loose;
pub use f::fiat_25519_tight_field_element as Fe;

pub const ZERO: Fe = Fe([0; 5]);
pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

#[inline(always)]
pub fn relax(a: &Fe) -> Loose {
    let mut o = Loose([0; 5]);
    f::fiat_25519_relax(&mut o, a);
    o
}

#[inline(always)]
pub fn add(a: &Fe, b: &Fe) -> Loose {
    let mut o = Loose([0; 5]);
    f::fiat_25519_add(&mut o, a, b);
    o
}

#[inline(always)]
pub fn sub(a: &Fe, b: &Fe) -> Loose {
    let mut o = Loose([0; 5]);
    f::fiat_25519_sub(&mut o, a, b);
    o
}

#[inline(always)]
pub fn opp(a: &Fe) -> Loose {
    let mut o = Loose([0; 5]);
    f::fiat_25519_opp(&mut o, a);
    o
}

#[inline(always)]
pub fn carry(a: &Loose) -> Fe {
    let mut o = ZERO;
    f::fiat_25519_carry(&mut o, a);
    o
}

#[inline(always)]
pub fn mul(a: &Loose, b: &Loose) -> Fe {
    let mut o = ZERO;
    f::fiat_25519_carry_mul(&mut o, a, b);
    o
}

#[inline(always)]
pub fn sq(a: &Fe) -> Fe {
    let mut o = ZERO;
    f::fiat_25519_carry_square(&mut o, &relax(a));
    o
}

/// Product of two tight elements.
#[inline(always)]
pub fn mul_t(a: &Fe, b: &Fe) -> Fe {
    mul(&relax(a), &relax(b))
}

/// `a` squared `n` times.
fn sq_n(a: &Fe, n: u32) -> Fe {
    let mut r = sq(a);
    for _ in 1..n {
        r = sq(&r);
    }
    r
}

/// Canonical (fully reduced) little-endian encoding.
#[inline(always)]
pub fn to_bytes(a: &Fe) -> [u8; 32] {
    let mut o = [0u8; 32];
    f::fiat_25519_to_bytes(&mut o, a);
    o
}

/// Decode 32 little-endian bytes. The top bit of the last byte must be clear.
pub fn from_bytes(b: &[u8; 32]) -> Fe {
    let mut o = ZERO;
    f::fiat_25519_from_bytes(&mut o, b);
    o
}

/// z^(p-2) = 1/z for z != 0. Addition chain from ref10: 254 squarings, 11 multiplications.
pub fn invert(z: &Fe) -> Fe {
    let z2 = sq(z); // z^2
    let z9 = mul_t(&sq_n(&z2, 2), z); // z^8 * z
    let z11 = mul_t(&z9, &z2); // z^11
    let z2_5_0 = mul_t(&sq(&z11), &z9); // z^(2^5 - 1)
    let z2_10_0 = mul_t(&sq_n(&z2_5_0, 5), &z2_5_0);
    let z2_20_0 = mul_t(&sq_n(&z2_10_0, 10), &z2_10_0);
    let z2_40_0 = mul_t(&sq_n(&z2_20_0, 20), &z2_20_0);
    let z2_50_0 = mul_t(&sq_n(&z2_40_0, 10), &z2_10_0);
    let z2_100_0 = mul_t(&sq_n(&z2_50_0, 50), &z2_50_0);
    let z2_200_0 = mul_t(&sq_n(&z2_100_0, 100), &z2_100_0);
    let z2_250_0 = mul_t(&sq_n(&z2_200_0, 50), &z2_50_0);
    mul_t(&sq_n(&z2_250_0, 5), &z11) // z^(2^255 - 32 + 11) = z^(p - 2)
}

/// Montgomery's trick: out[i] = 1 / zs[i] for every i, with one inversion and 3 (n - 1) multiplications.
/// All zs must be nonzero. `prefix` is scratch of the same length.
pub fn batch_invert(zs: &[Fe], prefix: &mut [Fe], out: &mut [Fe]) {
    let n = zs.len();
    debug_assert!(n >= 1 && prefix.len() >= n && out.len() >= n);
    prefix[0] = zs[0];
    for i in 1..n {
        prefix[i] = mul_t(&prefix[i - 1], &zs[i]);
    }
    let mut inv = invert(&prefix[n - 1]);
    for i in (1..n).rev() {
        out[i] = mul_t(&inv, &prefix[i - 1]);
        inv = mul_t(&inv, &zs[i]);
    }
    out[0] = inv;
}
