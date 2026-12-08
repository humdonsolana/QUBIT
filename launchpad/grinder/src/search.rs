//! Smallest-counter search: scan one block of counters per step, blocks handed out in order to N threads.
//!
//! Minimality argument. Blocks are claimed in increasing order from one counter, and a thread scans
//! its block in increasing order, so a block yields its smallest match first. A thread leaves a block
//! early, or declines to start one, only when the first counter it would still examine is at or
//! above the best match found so far; `best` never increases, so that counter is also at or above
//! the final answer. Hence every block that lies wholly below the final answer is scanned to its end,
//! and the block that holds the true smallest match is scanned up to it. `best` ends as the minimum
//! over all matches found, which is therefore the smallest match overall.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::b58::Suffix;
use crate::ed::{mul_base, Table};
use crate::fe::{batch_invert, mul_t, to_bytes, ZERO};
use crate::keygen::SeedGen;

/// Keys derived per batch inversion.
pub const BATCH: usize = 256;
/// Counters per scheduling block.
pub const DEFAULT_BLOCK: u64 = 1 << 14;

#[repr(align(64))]
struct Padded(AtomicU64);

/// What one thread needs to test counters: the table, the entropy and the suffix.
pub struct Scanner<'a> {
    table: &'a Table,
    entropy: [u8; 32],
    suffix: &'a Suffix,
}

impl<'a> Scanner<'a> {
    pub fn new(table: &'a Table, entropy: &[u8; 32], suffix: &'a Suffix) -> Scanner<'a> {
        Scanner {
            table,
            entropy: *entropy,
            suffix,
        }
    }

    /// Examine counters start .. start + len in increasing order. Returns the first one whose mint ends with
    /// the suffix, and how many counters were derived. Stops early, without a match, once a batch would start
    /// at or above `cutoff`. No heap allocation except when a match is confirmed.
    pub fn scan(&self, start: u64, len: u64, cutoff: &AtomicU64) -> (Option<u64>, u64) {
        let mut gen = SeedGen::new(&self.entropy);
        let (mut xs, mut ys, mut zs) = ([ZERO; BATCH], [ZERO; BATCH], [ZERO; BATCH]);
        let (mut prefix, mut inv) = ([ZERO; BATCH], [ZERO; BATCH]);
        let mut done = 0u64;
        while done < len {
            let base = start + done;
            if base >= cutoff.load(Relaxed) {
                break;
            }
            let cnt = (len - done).min(BATCH as u64) as usize;
            for k in 0..cnt {
                let p = mul_base(self.table, &gen.scalar(base + k as u64));
                xs[k] = p.x;
                ys[k] = p.y;
                zs[k] = p.z;
            }
            batch_invert(&zs[..cnt], &mut prefix[..cnt], &mut inv[..cnt]);
            for k in 0..cnt {
                let mut key = to_bytes(&mul_t(&ys[k], &inv[k]));
                if !self.suffix.low_bits_ok(key[31]) {
                    continue;
                }
                key[31] |= (to_bytes(&mul_t(&xs[k], &inv[k]))[0] & 1) << 7;
                if self.suffix.residue_matches(&key) {
                    assert!(
                        self.suffix.encoded_matches(&key),
                        "residue test and full base58 disagree for counter {}",
                        base + k as u64
                    );
                    return (Some(base + k as u64), done + cnt as u64);
                }
            }
            done += cnt as u64;
        }
        (None, done)
    }
}

#[derive(Debug)]
pub struct Outcome {
    /// The smallest counter, counting from 0, whose mint ends with the suffix.
    pub counter: u64,
    /// Counters derived over all threads, including work past the answer that finished in flight.
    pub keys: u64,
}

#[derive(Debug)]
pub struct Exhausted;

/// Smallest n >= 0 such that the mint for (entropy, n) ends with `suffix`.
pub fn find_min(
    table: &Table,
    entropy: &[u8; 32],
    suffix: &Suffix,
    threads: usize,
    block: u64,
) -> Result<Outcome, Exhausted> {
    assert!(threads >= 1 && block >= 1);
    let next_block = Padded(AtomicU64::new(0));
    let best = Padded(AtomicU64::new(u64::MAX));
    let total = AtomicU64::new(0);
    let block_limit = u64::MAX / block; // block indices at or above this would overflow u64 counters
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let scanner = Scanner::new(table, entropy, suffix);
                let mut keys = 0u64;
                loop {
                    let index = next_block.0.fetch_add(1, Relaxed);
                    if index >= block_limit {
                        break;
                    }
                    let start = index * block;
                    if start >= best.0.load(Relaxed) {
                        break;
                    }
                    let (hit, derived) = scanner.scan(start, block, &best.0);
                    keys += derived;
                    if let Some(n) = hit {
                        best.0.fetch_min(n, Relaxed);
                    }
                }
                total.fetch_add(keys, Relaxed);
            });
        }
    });
    match best.0.load(Relaxed) {
        u64::MAX => Err(Exhausted),
        counter => Ok(Outcome {
            counter,
            keys: total.load(Relaxed),
        }),
    }
}
