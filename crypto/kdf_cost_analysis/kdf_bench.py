#!/usr/bin/env python3
"""
kdf_bench.py

Measure how much work an attacker has to do per password guess against
different password storage choices, using only the Python standard library.

Compares:
  - raw MD5 / SHA-1 / SHA-256 (what you should never do)
  - PBKDF2-HMAC-SHA256 at several iteration counts
  - scrypt at several (n, r, p) settings

For each one it reports the time per hash on this machine and projects how
long it would take to exhaust a few common guess spaces at that speed.
The absolute numbers depend on your CPU; the ratios between rows are the
interesting part and they are stable.

Run:
  python3 kdf_bench.py
  python3 kdf_bench.py --json > results.json
  python3 kdf_bench.py --rounds 50    # fewer samples, faster
"""

import argparse
import hashlib
import json
import os
import platform
import time

PASSWORD = b"correct horse battery staple"
SALT = b"0123456789abcdef"

GUESS_SPACES = {
    "rockyou wordlist (14.3M)": 14_344_391,
    "8 lowercase letters": 26 ** 8,
    "8 chars, mixed case + digits": 62 ** 8,
}

SECONDS_PER_YEAR = 365.25 * 24 * 3600


def bench(fn, rounds):
    # Warm up once, then take the median of several timings so a scheduler
    # hiccup does not skew a row.
    fn()
    times = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    times.sort()
    return times[len(times) // 2]


def human_time(seconds):
    if seconds < 0.001:
        return f"{seconds * 1e6:.1f} us"
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    if seconds < 60:
        return f"{seconds:.1f} s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} h"
    if seconds < SECONDS_PER_YEAR:
        return f"{seconds / 86400:.1f} days"
    return f"{seconds / SECONDS_PER_YEAR:,.1f} years"


def candidates():
    yield "md5", lambda: hashlib.md5(SALT + PASSWORD).digest()
    yield "sha1", lambda: hashlib.sha1(SALT + PASSWORD).digest()
    yield "sha256", lambda: hashlib.sha256(SALT + PASSWORD).digest()
    for it in (1_000, 100_000, 600_000):
        yield f"pbkdf2_sha256 {it:,} iters", (lambda it=it: hashlib.pbkdf2_hmac("sha256", PASSWORD, SALT, it))
    for n_log2, r, p in ((14, 8, 1), (15, 8, 1), (17, 8, 1)):
        n = 1 << n_log2
        yield f"scrypt n=2^{n_log2} r={r} p={p}", (lambda n=n, r=r, p=p: hashlib.scrypt(PASSWORD, salt=SALT, n=n, r=r, p=p, maxmem=256 * 1024 * 1024))


def run(rounds):
    rows = []
    for name, fn in candidates():
        # Slow candidates get fewer samples so the whole run stays short.
        r = rounds if "pbkdf2" not in name and "scrypt" not in name else max(3, rounds // 10)
        per_hash = bench(fn, r)
        rate = 1 / per_hash
        row = {
            "algorithm": name,
            "seconds_per_hash": per_hash,
            "hashes_per_second": rate,
            "exhaust": {label: size / rate for label, size in GUESS_SPACES.items()},
        }
        rows.append(row)
    return rows


def print_table(rows):
    print(f"machine: {platform.machine()}, {os.cpu_count()} cpu(s), python {platform.python_version()}")
    print("single core, pure Python stdlib; a GPU cracker is far faster on the fast rows\n")
    labels = list(GUESS_SPACES)
    head = f"{'algorithm':<30} {'per hash':>12} {'hashes/s':>14} | " + " | ".join(f"{l:>28}" for l in labels)
    print(head)
    print("-" * len(head))
    for r in rows:
        ex = " | ".join(f"{human_time(r['exhaust'][l]):>28}" for l in labels)
        print(f"{r['algorithm']:<30} {human_time(r['seconds_per_hash']):>12} {r['hashes_per_second']:>14,.0f} | {ex}")


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--rounds", type=int, default=200, help="timing samples for the fast hashes")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    rows = run(args.rounds)
    if args.json:
        print(json.dumps({"machine": platform.machine(), "python": platform.python_version(), "rows": rows}, indent=2))
    else:
        print_table(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
