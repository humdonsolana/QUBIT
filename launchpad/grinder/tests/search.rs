//! Scanner and multi-threaded smallest-counter search against a naive single-threaded reference
//! (SHA-256 from the sha2 hasher API, keys from ed25519-dalek, full base58 encoding).

mod common;

use std::sync::atomic::AtomicU64;

use common::*;
use qbit_grind::b58;
use qbit_grind::search::{find_min, Scanner, BATCH};
use qbit_grind::{Suffix, Table};

/// All matches in start..start+len from the scanner, by repeated first-match scans.
fn scanner_hits(entropy: &[u8; 32], suffix: &Suffix, start: u64, len: u64) -> Vec<u64> {
    let table = Table::global();
    let scanner = Scanner::new(table, entropy, suffix);
    let never = AtomicU64::new(u64::MAX);
    let (mut hits, mut pos) = (Vec::new(), start);
    while pos < start + len {
        match scanner.scan(pos, start + len - pos, &never).0 {
            Some(n) => {
                hits.push(n);
                pos = n + 1;
            }
            None => break,
        }
    }
    hits
}

fn reference_hits(entropy: &[u8; 32], suffix: &str, start: u64, len: u64) -> Vec<u64> {
    (start..start + len)
        .filter(|&n| b58::encode(&dalek_mint(entropy, n)).ends_with(suffix))
        .collect()
}

#[test]
fn scanner_finds_exactly_the_reference_matches() {
    // suffix "1" matches 1 key in 58, "q" 1 in 58, "qb" 1 in 3364: many hits, all batch alignments
    let len = scale(2_500, 200);
    for (i, suffix) in ["1", "q", "z", "qb", "bit"].iter().enumerate() {
        for e in 0..scale(4, 1) {
            let entropy = rand32("scan", (i as u64) * 100 + e);
            for start in [0u64, 7, BATCH as u64 - 1, BATCH as u64, 130, 1_000_003] {
                let s = Suffix::parse(suffix).unwrap();
                let (want, got) = (
                    reference_hits(&entropy, suffix, start, len),
                    scanner_hits(&entropy, &s, start, len),
                );
                assert_eq!(got, want, "suffix {suffix} start {start} entropy #{e}");
            }
        }
    }
}

#[test]
fn scanner_respects_cutoff() {
    let entropy = rand32("cutoff", 1);
    let s = Suffix::parse("1").unwrap(); // hits are frequent
    let want = reference_hits(&entropy, "1", 0, 3 * BATCH as u64);
    assert!(want.len() >= 2);
    let table = Table::global();
    let scanner = Scanner::new(table, &entropy, &s);
    // cutoff right at the first hit: batches starting at or above it are skipped, the first hit itself is still found
    // when its batch starts below the cutoff
    let cutoff = AtomicU64::new(want[0] + 1);
    let (hit, derived) = scanner.scan(0, 10_000, &cutoff);
    assert_eq!(hit, Some(want[0]));
    assert!(derived <= BATCH as u64 * (want[0] / BATCH as u64 + 1));
    // a cutoff of 0 examines nothing
    let zero = AtomicU64::new(0);
    assert_eq!(scanner.scan(0, 10_000, &zero), (None, 0));
}

#[test]
fn find_min_matches_naive_for_every_schedule() {
    let table = Table::global();
    let suffixes = [("q", 120u64), ("qb", 20), ("1", 200)];
    for (suffix, count) in suffixes {
        let s = Suffix::parse(suffix).unwrap();
        for e in 0..scale(count, 6) {
            let entropy = rand32("min", e + suffix.len() as u64 * 1000);
            let want = naive_min(&entropy, suffix, 1_000_000).unwrap();
            for threads in [1usize, 2, 3, 8] {
                for block in [1u64, 2, 5, 64, 100, 1000, 16384] {
                    let got = find_min(table, &entropy, &s, threads, block)
                        .unwrap()
                        .counter;
                    assert_eq!(
                        got, want,
                        "suffix {suffix} entropy #{e} threads {threads} block {block}"
                    );
                }
            }
        }
    }
}

#[test]
fn find_min_matches_naive_when_the_answer_is_zero_or_tiny() {
    // suffix "1" gives n = 0 for about 1 entropy in 58
    let table = Table::global();
    let s = Suffix::parse("1").unwrap();
    let mut zero_seen = false;
    for e in 0..scale(400, 40) {
        let entropy = rand32("tiny", e);
        let want = naive_min(&entropy, "1", 1_000_000).unwrap();
        zero_seen |= want == 0;
        for (threads, block) in [(1usize, 64u64), (4, 1), (4, 64), (8, 3)] {
            assert_eq!(
                find_min(table, &entropy, &s, threads, block)
                    .unwrap()
                    .counter,
                want,
                "entropy #{e}"
            );
        }
    }
    assert!(
        zero_seen || cfg!(debug_assertions),
        "no entropy with answer 0 in the sample"
    );
}

#[test]
fn repeated_runs_are_deterministic() {
    let table = Table::global();
    let s = Suffix::parse("qb").unwrap();
    let entropy = rand32("repeat", 9);
    let first = find_min(table, &entropy, &s, 4, 7).unwrap().counter;
    for _ in 0..scale(200, 10) {
        assert_eq!(find_min(table, &entropy, &s, 4, 7).unwrap().counter, first);
    }
}
