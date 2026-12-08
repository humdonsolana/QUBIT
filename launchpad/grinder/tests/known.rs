//! Known answers for the published rule with the real "qbit" suffix, found by the Python reference
//! (solders, one key at a time from n = 0, as launchpad/pool.py did before this crate).

mod common;

use common::*;
use qbit_grind::b58;
use qbit_grind::keygen::{counter_seed, pubkey_from_seed};
use qbit_grind::{find_min, Suffix, Table, DEFAULT_BLOCK};

/// (entropy, smallest counter, mint). The entropies are SHA-256("qbit-grind-kat-<i>") for i = 28, 34, 55, 126.
const SMALL: [(&str, u64, &str); 4] = [
    (
        "4f773ba8d81cb78d10a4b109b5612b5ed5d097e53a3ff2c83d96c57949b108ee",
        215065,
        "6MmNz4FGpKWgec1qqGj43hpraqejQVib2bBNSrT6qbit",
    ),
    (
        "1f4da4dd9374412d6f0d73b401d9feeeaa005d2e0b2df423c2c2fe7a378af2b5",
        335746,
        "9J3bPY4tiShwStoEkwfUoZ9zSh9S3H5KHc5iWFpoqbit",
    ),
    (
        "1247b8bf36344a5ef059ebc87da01a8dee5d97d05b7f1add6c7e2c419eed413a",
        123913,
        "B6zNGVMpeUfhAg6V83RTSt4Kf1uVLPf6Qq47ykzvqbit",
    ),
    (
        "26a7f2a7b2a8892b16dee3f654f3062b4138a7da206a7ed3b34909bf8d83ff60",
        95869,
        "HfYjMcbHgqQUMM6zQ9rDqn47vWob1VT6wVGRzrTHqbit",
    ),
];

/// Slots 2 and 258 of the launchpad's local-simulator (dry run) jobs, ground by pool.py: their bits are test data, not quantum data.
const DRY: [(&str, u64, &str); 2] = [
    (
        "c2354ba2e602db97c42a66fae252e1517a7fae58bb2384ed86f6107aa39b68db",
        4249065,
        "6w5oFY69AWUJ6V5tKn2mzrneN3pSAhbzVKEYM6xJqbit",
    ),
    (
        "528a9a5a911d125f8c802a9a329e7728be6a216f23397c5dbaeaf9c9a0fbc170",
        6619947,
        "3gtEyWUVwVhxKeUCrfJnpZi2zxdAJBobX9w9SePHqbit",
    ),
];

fn check(cases: &[(&str, u64, &str)], thread_counts: &[usize]) {
    let table = Table::global();
    let suffix = Suffix::parse("qbit").unwrap();
    for &(entropy, n, mint) in cases {
        let entropy = hex32(entropy);
        for &threads in thread_counts {
            let found = find_min(table, &entropy, &suffix, threads, DEFAULT_BLOCK)
                .unwrap()
                .counter;
            assert_eq!(
                found,
                n,
                "entropy {} with {threads} threads",
                entropy
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
        assert_eq!(
            b58::encode(&pubkey_from_seed(table, &counter_seed(&entropy, n))),
            mint
        );
        assert!(mint.ends_with("qbit"));
    }
}

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "too slow without optimisation; run with --release"
)]
fn qbit_known_answers() {
    check(&SMALL, &[1, 4]);
}

#[test]
#[ignore = "about 10 seconds; run with: cargo test --release -- --ignored"]
fn qbit_known_answers_from_the_dry_pool() {
    check(&DRY, &[4]);
}
