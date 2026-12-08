#!/usr/bin/env python3
"""Remote grinding worker: reads a slot's 32-byte entropy (hex) on stdin and prints the smallest counter n whose
mint, base58(ed25519 public key of SHA-256(entropy || n as 8-byte big-endian)), ends in the suffix. Same rule and
round-based search as launchpad/pool.py, on every core of this machine."""

import hashlib
import multiprocessing
import os
import sys

from solders.keypair import Keypair

SUFFIX = sys.argv[1] if len(sys.argv) > 1 else "qbit"
CHUNK = 50_000


def scan(task):
    entropy, start, size = task
    for n in range(start, start + size):
        if str(Keypair.from_seed(hashlib.sha256(entropy + n.to_bytes(8, "big")).digest()).pubkey()).endswith(SUFFIX):
            return n
    return None


def main():
    entropy = bytes.fromhex(sys.stdin.readline().strip())
    if len(entropy) != 32:
        raise SystemExit("entropy must be 32 bytes of hex")
    workers = os.cpu_count() or 1
    with multiprocessing.Pool(workers) as pool:
        start = 0
        while True:
            tasks = [(entropy, start + i * CHUNK, CHUNK) for i in range(workers * 4)]
            hits = [n for n in pool.map(scan, tasks) if n is not None]
            if hits:
                print(min(hits), flush=True)
                return
            start += len(tasks) * CHUNK


if __name__ == "__main__":
    main()
