#!/usr/bin/env python3
"""Grinds pool slots on another machine over SSH. Sends a slot's entropy to qbit-grind there (qbit_counter.py if the native
binary fails), gets the smallest
counter back, checks it here (solders and the RFC 8032 code in src/verify.py, plus the suffix) and stores the slot as
ready. It takes slots from the top of the sealed IBM job, so it never works on the slot the local grinder (which
starts from the bottom) is on.

Usage: remote_grind.py USER@HOST [STOCK]
"""

import json
import os
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

import verify  # noqa: E402
from solders.keypair import Keypair  # noqa: E402

DB_PATH = os.path.join(ROOT, "private", "launchpad", "pool.db")
KEY = os.path.expanduser("~/.ssh/grind_key")
SUFFIX = "qbit"
SELECTED = "FROM slots JOIN jobs USING (job_id) WHERE jobs.dry_run = 0 AND jobs.merkle_root IS NOT NULL"


def main(host: str, stock: int) -> None:
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.execute("PRAGMA journal_mode=WAL")
    while True:
        ready = db.execute(f"SELECT COUNT(*) {SELECTED} AND slots.status = 'ready'").fetchone()[0]
        row = db.execute(f"SELECT slots.id, slots.bitstrings {SELECTED} AND slots.status = 'new' ORDER BY slots.id DESC LIMIT 1").fetchone()
        if ready >= stock or row is None:
            time.sleep(15)
            continue
        slot_id, bitstrings = row
        entropy = verify.bits_to_entropy(json.loads(bitstrings))
        started = time.monotonic()
        out = subprocess.run(
            ["ssh", "-i", KEY, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", host,
             "read e; echo $e | ~/qbit-grind --threads $(nproc) || echo $e | ~/venv/bin/python ~/qbit_counter.py"],
            input=entropy.hex() + "\n", capture_output=True, text=True, timeout=3600)
        if out.returncode != 0 or not out.stdout.strip().isdigit():
            print(f"remote failed on slot {slot_id}: {out.stderr.strip()[-200:]}", flush=True)
            time.sleep(20)
            continue
        counter = int(out.stdout.strip())
        seed = verify.counter_seed(entropy, counter)
        mint = str(Keypair.from_seed(seed).pubkey())
        if verify.b58encode(verify.secret_to_public(seed)) != mint or not mint.endswith(SUFFIX):
            print(f"slot {slot_id}: remote counter {counter} does not give a {SUFFIX} mint, skipped", flush=True)
            continue
        changed = db.execute("UPDATE slots SET counter = ?, mint = ?, status = 'ready' WHERE id = ? AND status = 'new'",
                             (counter, mint, slot_id)).rowcount
        db.commit()
        print(f"Ready (remote): slot {slot_id} -> {mint} (n={counter}, {time.monotonic() - started:.0f}s)"
              f"{'' if changed else ' [already taken locally]'}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) == 3 else 30)
