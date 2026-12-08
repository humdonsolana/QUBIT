//! Field, point and key derivation against RFC 8032 vectors and the independent ed25519-dalek.

mod common;

use common::*;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use qbit_grind::ed::{compress, mul_base, recode, Ext, Table, BX, BY, D, D2, HALF, INV2, NW, W};
use qbit_grind::fe::{self, add, batch_invert, carry, invert, mul_t, sub, to_bytes, Fe, ONE, ZERO};
use qbit_grind::keygen::{counter_seed, pubkey_from_seed, scalar_from_seed, SeedGen};

fn fe_from_u64(v: u64) -> Fe {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&v.to_le_bytes());
    fe::from_bytes(&b)
}

fn is_zero(a: &Fe) -> bool {
    to_bytes(a) == [0u8; 32]
}

#[test]
fn rfc8032_vectors() {
    // RFC 8032 section 7.1, secret key -> public key. Checked against RFC 8032 section 6 code (src/verify.py).
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ),
        (
            "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
            "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        ),
        (
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        ),
    ];
    let table = Table::global();
    for (sk, pk) in vectors {
        assert_eq!(pubkey_from_seed(table, &hex32(sk)), hex32(pk), "seed {sk}");
    }
}

#[test]
fn constants_are_what_the_comments_say() {
    // d = -121665 / 121666: D * 121666 + 121665 == 0, and D2 == 2 D, and INV2 * 2 == 1
    let lhs = add(&mul_t(&D, &fe_from_u64(121666)), &fe_from_u64(121665));
    assert!(is_zero(&carry(&lhs)));
    assert_eq!(to_bytes(&carry(&add(&D, &D))), to_bytes(&D2));
    assert_eq!(to_bytes(&carry(&add(&INV2, &INV2))), to_bytes(&ONE));
    // B lies on -x^2 + y^2 = 1 + d x^2 y^2
    let (x2, y2) = (fe::sq(&BX), fe::sq(&BY));
    let left = carry(&sub(&y2, &x2));
    let left = carry(&sub(&left, &ONE));
    let right = mul_t(&mul_t(&x2, &y2), &D);
    assert_eq!(to_bytes(&left), to_bytes(&right));
    // B encodes as 0x58 followed by 31 x 0x66
    let b = Ext {
        x: BX,
        y: BY,
        z: ONE,
        t: mul_t(&BX, &BY),
    };
    let mut want = [0x66u8; 32];
    want[0] = 0x58;
    assert_eq!(compress(&b), want);
}

#[test]
fn invert_and_batch_invert() {
    let n = scale(500, 20) as usize;
    let zs: Vec<Fe> = (0..n)
        .map(|i| {
            fe::from_bytes(&{
                let mut b = rand32("inv", i as u64);
                b[31] &= 0x7f;
                b
            })
        })
        .collect();
    let (mut prefix, mut out) = (vec![ZERO; n], vec![ZERO; n]);
    batch_invert(&zs, &mut prefix, &mut out);
    for (z, zi) in zs.iter().zip(&out) {
        assert_eq!(to_bytes(&mul_t(z, zi)), to_bytes(&ONE));
        assert_eq!(to_bytes(&invert(z)), to_bytes(zi));
    }
    // one element is its own batch
    let (mut p1, mut o1) = ([ZERO], [ZERO]);
    batch_invert(&zs[..1], &mut p1, &mut o1);
    assert_eq!(to_bytes(&o1[0]), to_bytes(&invert(&zs[0])));
}

#[test]
fn recode_reconstructs_the_scalar() {
    // sum of d_i * 2^(W i) must equal the scalar; checked with 128-bit-wide limb arithmetic on four u64 words
    for i in 0..scale(2000, 100) {
        let mut a = scalar_from_seed(&rand32("recode", i));
        if i % 7 == 0 {
            a = [u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1];
        }
        if i % 11 == 0 {
            a = [
                0x8080808080808080,
                0x8080808080808080,
                0x8080808080808080,
                0x4080808080808080,
            ];
        }
        let digits = recode(&a);
        assert!(digits
            .iter()
            .all(|&d| (-(HALF as i16) < d) && (d <= HALF as i16)));
        // rebuild: acc = acc * 2^W + d from the top digit down, in a 5-limb little-endian integer with sign handled by borrow
        let mut acc = [0i128; 5]; // limbs of 64 bits, signed carries
        for &d in digits.iter().rev() {
            let mut carry = d as i128;
            for limb in acc.iter_mut() {
                let v = (*limb << W) + carry;
                *limb = v & 0xffff_ffff_ffff_ffff;
                carry = v >> 64;
            }
        }
        let rebuilt: Vec<u64> = acc.iter().map(|&l| l as u64).collect();
        assert_eq!(&rebuilt[..4], &a[..], "scalar {a:x?}");
        assert_eq!(rebuilt[4], 0);
    }
    const { assert!(NW * W >= 255) };
}

fn scalar_bytes(a: &[u64; 4]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for (chunk, limb) in b.chunks_exact_mut(8).zip(a) {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    b
}

#[test]
fn mul_base_matches_dalek_on_edge_scalars() {
    let table = Table::global();
    let mut scalars: Vec<[u64; 4]> = vec![
        [0; 4],
        [1, 0, 0, 0],
        [2, 0, 0, 0],
        [0, 0, 0, 1 << 62],
        [255, 0, 0, 0],
        [256, 0, 0, 0],
    ];
    for pat in [0x00u8, 0x01, 0x7f, 0x80, 0x81, 0xff, 0xfe, 0x55, 0xaa] {
        let mut b = [pat; 32];
        b[31] &= 0x7f;
        scalars.push(std::array::from_fn(|i| {
            u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap())
        }));
    }
    for i in 0..scale(3000, 60) {
        let mut b = rand32("edge", i);
        b[31] &= 0x7f;
        scalars.push(std::array::from_fn(|i| {
            u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap())
        }));
    }
    for a in scalars {
        let want = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(scalar_bytes(&a)))
            .compress()
            .to_bytes();
        assert_eq!(compress(&mul_base(table, &a)), want, "scalar {a:x?}");
    }
}

#[test]
fn pubkey_matches_dalek_for_random_seeds() {
    let table = Table::global();
    for i in 0..scale(30_000, 200) {
        let seed = rand32("seed", i);
        assert_eq!(
            pubkey_from_seed(table, &seed),
            dalek_pubkey(&seed),
            "seed {}",
            seed.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
}

#[test]
fn prebuilt_sha_blocks_match_the_hasher() {
    for i in 0..scale(2000, 100) {
        let entropy = rand32("entropy", i);
        let mut gen = SeedGen::new(&entropy);
        for n in [0, 1, i, i * 977 + 3, 0x00ff_ffff_ffff_ffff, u64::MAX - i] {
            assert_eq!(gen.seed(n), counter_seed(&entropy, n));
            assert_eq!(gen.scalar(n), scalar_from_seed(&counter_seed(&entropy, n)));
        }
    }
}
