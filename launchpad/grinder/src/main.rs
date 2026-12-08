//! qbit-grind: read one line of 64 hex characters (the 32-byte entropy) on stdin, print the smallest
//! counter n whose mint ends with the suffix (default "qbit") on stdout.

use std::io::{self, BufRead};
use std::process::ExitCode;
use std::time::Instant;

use qbit_grind::{find_min, parse_hex32, self_test, Suffix, Table, DEFAULT_BLOCK};

const USAGE: &str = "usage: qbit-grind [--threads N] [--suffix S] [--stats]
  stdin   one line: 64 hex characters, the 32-byte entropy
  stdout  the smallest counter n (decimal) whose mint ends with S; S defaults to qbit
  --threads N  worker threads, default: all CPUs
  --suffix S   base58 suffix, 1 to 10 characters (for tests; the launchpad rule is qbit)
  --stats      print the keys tried and the rate on stderr
";

fn fail(code: u8, message: impl std::fmt::Display) -> ExitCode {
    eprintln!("qbit-grind: {message}");
    ExitCode::from(code)
}

fn main() -> ExitCode {
    // A panic in any worker means a bug, and the other workers would keep searching: end the whole process now.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("qbit-grind: internal error: {info}");
        std::process::exit(101);
    }));
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut suffix = String::from("qbit");
    let mut stats = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--threads" => match args
                .next()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&n| n >= 1)
            {
                Some(n) => threads = n,
                None => return fail(2, "--threads needs an integer of at least 1"),
            },
            "--suffix" => match args.next() {
                Some(s) => suffix = s,
                None => return fail(2, "--suffix needs a value"),
            },
            "--stats" => stats = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => return fail(2, format!("unknown argument {other:?}\n{USAGE}")),
        }
    }
    let suffix = match Suffix::parse(&suffix) {
        Ok(s) => s,
        Err(e) => return fail(2, e),
    };

    let mut line = String::new();
    if let Err(e) = io::stdin().lock().read_line(&mut line) {
        return fail(2, format!("cannot read stdin: {e}"));
    }
    let entropy = match parse_hex32(line.trim()) {
        Ok(e) => e,
        Err(e) => return fail(2, format!("bad entropy on stdin: {e}")),
    };

    let table = Table::global();
    if let Err(e) = self_test(table) {
        return fail(3, format!("self test failed: {e}"));
    }

    let started = Instant::now();
    match find_min(table, &entropy, &suffix, threads, DEFAULT_BLOCK) {
        Ok(outcome) => {
            println!("{}", outcome.counter);
            if stats {
                let secs = started.elapsed().as_secs_f64();
                eprintln!(
                    "qbit-grind: threads={threads} keys={} secs={secs:.3} keys_per_sec={:.0} keys_per_sec_per_thread={:.0}",
                    outcome.keys,
                    outcome.keys as f64 / secs,
                    outcome.keys as f64 / secs / threads as f64
                );
            }
            ExitCode::SUCCESS
        }
        Err(_) => fail(4, "counter space exhausted without a match"),
    }
}
