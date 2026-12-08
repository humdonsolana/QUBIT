//! Edwards25519 in extended coordinates and a fixed-base scalar multiplication for RFC 8032 key generation.
//!
//! The multiplication is variable time on purpose: the grinder checks billions of keys and never signs.
//! Formulas are the twisted Edwards a = -1 "hwcd-3" ones, the same as the RFC 8032 section 6 reference
//! (`point_add` in src/verify.py), which are complete: they hold for doubling and for the identity.
//!
//! Extended coordinates (X : Y : Z : T) and (sX : sY : sZ : sT) are the same point for any nonzero s.
//! The table stores every point halved (see `Niels`), which makes each addition scale the accumulator
//! by 1/4; the scale is irrelevant because only X/Z and Y/Z are ever read.

use crate::fe::{self, add, carry, mul, mul_t, relax, sub, Fe, Loose, ONE, ZERO};

/// d = -121665 / 121666 (computed from the definition with Python integers; checked in tests).
pub const D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);
/// 2d.
pub const D2: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);
/// 1/2 = (p + 1) / 2.
pub const INV2: Fe = Fe([
    0x7fffffffffff7,
    0x7ffffffffffff,
    0x7ffffffffffff,
    0x7ffffffffffff,
    0x3ffffffffffff,
]);
/// Base point B, x and y (RFC 8032 section 5.1; checked in tests against the curve equation).
pub const BX: Fe = Fe([
    0x62d608f25d51a,
    0x412a4b4f6592a,
    0x75b7171a4b31d,
    0x1ff60527118fe,
    0x216936d3cd6e5,
]);
pub const BY: Fe = Fe([
    0x6666666666658,
    0x4cccccccccccc,
    0x1999999999999,
    0x3333333333333,
    0x6666666666666,
]);

/// Window width in bits. The scalar is cut into NW signed digits of W bits each.
pub const W: usize = 13;
/// Largest digit magnitude; the table holds the multiples 1..=HALF of every window base.
pub const HALF: usize = 1 << (W - 1);
/// Number of windows: enough for any 255-bit scalar (clamped scalars are below 2^255).
pub const NW: usize = 255usize.div_ceil(W);

/// Point in extended coordinates: x = X/Z, y = Y/Z, x*y = T/Z.
#[derive(Clone, Copy)]
pub struct Ext {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub t: Fe,
}

impl Ext {
    pub const IDENTITY: Ext = Ext {
        x: ZERO,
        y: ONE,
        z: ONE,
        t: ZERO,
    };
}

/// Affine point cached for fast addition, halved: ((y + x) / 2, (y - x) / 2, d * x * y). 128 bytes, two cache lines.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Niels {
    pub ypx: Fe,
    pub ymx: Fe,
    pub xyd: Fe,
}

/// General addition of two extended points (10 multiplications). Used to build the table.
pub fn add_ext(p: &Ext, q: &Ext) -> Ext {
    let a = mul(&sub(&p.y, &p.x), &sub(&q.y, &q.x));
    let b = mul(&add(&p.y, &p.x), &add(&q.y, &q.x));
    let c = mul(&relax(&mul_t(&p.t, &D2)), &relax(&q.t));
    let zz = mul_t(&p.z, &q.z);
    let d = carry(&add(&zz, &zz));
    let e = sub(&b, &a);
    let f = sub(&d, &c);
    let g = add(&d, &c);
    let h = add(&b, &a);
    Ext {
        x: mul(&e, &f),
        y: mul(&g, &h),
        z: mul(&f, &g),
        t: mul(&e, &h),
    }
}

/// The three field elements of `q`, or of -q when `neg` is all ones (u64::MAX); `neg` is 0 otherwise.
/// Branch free: -((y+x)/2, (y-x)/2, k) = ((y-x)/2, (y+x)/2, -k). The negated element is loose.
#[inline(always)]
fn signed(q: &Niels, neg: u64) -> ([u64; 5], [u64; 5], [u64; 5]) {
    let mut ypx = q.ypx.0;
    let mut ymx = q.ymx.0;
    let mut k = q.xyd.0;
    let nk = fe::opp(&q.xyd).0;
    for i in 0..5 {
        let s = (ypx[i] ^ ymx[i]) & neg;
        ypx[i] ^= s;
        ymx[i] ^= s;
        k[i] ^= (k[i] ^ nk[i]) & neg;
    }
    (ypx, ymx, k)
}

/// p + q (or p - q), scaled by 1/4. 7 multiplications. With q halved, D = 2Z of the textbook formula is just Z.
#[inline(always)]
pub fn madd(p: &Ext, q: &Niels, neg: u64) -> Ext {
    let (ypx, ymx, k) = signed(q, neg);
    let a = mul(&sub(&p.y, &p.x), &Loose(ymx));
    let b = mul(&add(&p.y, &p.x), &Loose(ypx));
    let c = mul(&relax(&p.t), &Loose(k));
    let e = sub(&b, &a);
    let f = sub(&p.z, &c);
    let g = add(&p.z, &c);
    let h = add(&b, &a);
    Ext {
        x: mul(&e, &f),
        y: mul(&g, &h),
        z: mul(&f, &g),
        t: mul(&e, &h),
    }
}

/// The point q (or -q) itself as an extended point: x = ypx - ymx, y = ypx + ymx, z = 1, t = x y. One multiplication.
#[inline(always)]
fn from_niels(q: &Niels, neg: u64) -> Ext {
    let (ypx, ymx, _) = signed(q, neg);
    let (ypx, ymx) = (Fe(ypx), Fe(ymx));
    let (x, y) = (sub(&ypx, &ymx), add(&ypx, &ymx));
    Ext {
        x: carry(&x),
        y: carry(&y),
        z: ONE,
        t: mul(&x, &y),
    }
}

/// Precomputed multiples (j + 1) * 2^(W i) * B for every window i and j in 0..HALF, in affine Niels form.
pub struct Table {
    entries: Box<[Niels]>,
}

impl Table {
    pub fn build() -> Table {
        let n = NW * HALF;
        let mut pts: Vec<Ext> = Vec::with_capacity(n);
        let mut base = Ext {
            x: BX,
            y: BY,
            z: ONE,
            t: mul_t(&BX, &BY),
        };
        for _ in 0..NW {
            let mut acc = base;
            pts.push(acc);
            for _ in 1..HALF {
                acc = add_ext(&acc, &base);
                pts.push(acc);
            }
            base = add_ext(&acc, &acc); // acc = HALF * base, so twice it is 2^W * base
        }
        let zs: Vec<Fe> = pts.iter().map(|p| p.z).collect();
        let mut prefix = vec![ZERO; n];
        let mut inv = vec![ZERO; n];
        fe::batch_invert(&zs, &mut prefix, &mut inv);
        let entries: Vec<Niels> = pts
            .iter()
            .zip(&inv)
            .map(|(p, zi)| {
                let x = mul_t(&p.x, zi);
                let y = mul_t(&p.y, zi);
                Niels {
                    ypx: mul(&add(&y, &x), &relax(&INV2)),
                    ymx: mul(&sub(&y, &x), &relax(&INV2)),
                    xyd: mul_t(&mul_t(&x, &y), &D),
                }
            })
            .collect();
        Table {
            entries: entries.into_boxed_slice(),
        }
    }

    /// The process-wide table, built on first use (tens of milliseconds).
    pub fn global() -> &'static Table {
        static TABLE: std::sync::OnceLock<Table> = std::sync::OnceLock::new();
        TABLE.get_or_init(Table::build)
    }

    #[inline(always)]
    fn entry(&self, window: usize, magnitude: usize) -> &Niels {
        &self.entries[window * HALF + magnitude - 1]
    }

    /// Ask the cache for both lines of an entry. Harmless for any address, so a zero digit needs no branch.
    #[inline(always)]
    fn prefetch(&self, window: usize, magnitude: usize) {
        let p = self
            .entries
            .as_ptr()
            .wrapping_add(window * HALF + magnitude)
            .wrapping_sub(1) as *const i8;
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a prefetch is a hint; it never faults, whatever the address.
        unsafe {
            use core::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
            _mm_prefetch::<_MM_HINT_T0>(p);
            _mm_prefetch::<_MM_HINT_T0>(p.wrapping_add(64));
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = p;
    }
}

/// Signed radix-2^W digits of a 255-bit little-endian scalar, each in -HALF+1 ..= HALF.
#[inline(always)]
pub fn recode(a: &[u64; 4]) -> [i16; NW] {
    debug_assert!(a[3] >> 63 == 0, "scalar must be below 2^255");
    let mut digits = [0i16; NW];
    let mut carry_in = 0i32;
    for (i, digit) in digits.iter_mut().enumerate() {
        let bit = i * W;
        let (limb, shift) = (bit / 64, bit % 64);
        let mut v = a[limb] >> shift;
        if shift + W > 64 && limb + 1 < 4 {
            v |= a[limb + 1] << (64 - shift);
        }
        let mut d = (v & ((1u64 << W) - 1)) as i32 + carry_in;
        let c = ((HALF as i32 - d) as u32 >> 31) as i32; // 1 when d > HALF
        d -= c << W;
        carry_in = c;
        *digit = d as i16;
    }
    debug_assert!(carry_in == 0);
    digits
}

/// a * B for a 255-bit scalar, as an extended point (scaled by some power of 1/4; see the module comment).
#[inline(always)]
pub fn mul_base(table: &Table, a: &[u64; 4]) -> Ext {
    let digits = recode(a);
    for (i, &digit) in digits.iter().enumerate() {
        let v = digit as i32;
        table.prefetch(i, ((v ^ (v >> 31)) - (v >> 31)) as usize);
    }
    let mut first = 0;
    while first < NW && digits[first] == 0 {
        first += 1;
    }
    if first == NW {
        return Ext::IDENTITY;
    }
    let mut acc = {
        let v = digits[first] as i32;
        let sign = v >> 31; // 0 or -1
        from_niels(
            table.entry(first, ((v ^ sign) - sign) as usize),
            sign as i64 as u64,
        )
    };
    for (i, &digit) in digits.iter().enumerate().skip(first + 1) {
        let v = digit as i32;
        if v == 0 {
            continue;
        }
        let sign = v >> 31;
        acc = madd(
            &acc,
            table.entry(i, ((v ^ sign) - sign) as usize),
            sign as i64 as u64,
        );
    }
    acc
}

/// RFC 8032 point encoding: y little endian, bit 255 holds the parity of x.
pub fn compress(p: &Ext) -> [u8; 32] {
    let zi = fe::invert(&p.z);
    let x = mul_t(&p.x, &zi);
    let y = mul_t(&p.y, &zi);
    let mut out = fe::to_bytes(&y);
    out[31] |= (fe::to_bytes(&x)[0] & 1) << 7;
    out
}
