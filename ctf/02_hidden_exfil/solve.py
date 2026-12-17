#!/usr/bin/env python3
"""
solve.py

Find DNS exfiltration in a query log and reassemble the data.

Method:
  1. Count queries per domain and look at label length and entropy.
     Exfil domains have long, high entropy subdomains and few repeats.
  2. Pull the queries for the suspicious domain, sort by the sequence
     number in the first label, concatenate the payload labels.
  3. Try base32, base64 and hex decoding until something readable appears.
"""

import base64
import math
import re
import sys
from collections import Counter, defaultdict


def entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def registered_domain(fqdn):
    parts = fqdn.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else fqdn


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "dns.log"
    queries = []
    for line in open(path):
        parts = line.split()
        if len(parts) < 5 or parts[2] != "query":
            continue
        queries.append({"ts": parts[0], "src": parts[1], "qtype": parts[3], "name": parts[4]})

    per_domain = defaultdict(list)
    for q in queries:
        per_domain[registered_domain(q["name"])].append(q)

    print(f"{'domain':<28} {'queries':>7} {'avg sub len':>11} {'avg entropy':>11} {'unique':>6}")
    scored = []
    for dom, qs in per_domain.items():
        subs = [q["name"][: -len(dom) - 1] for q in qs]
        avg_len = sum(len(s) for s in subs) / len(subs)
        avg_ent = sum(entropy(s) for s in subs) / len(subs)
        uniq = len(set(subs)) / len(subs)
        scored.append((avg_len * avg_ent * uniq, dom, len(qs), avg_len, avg_ent, uniq))
    scored.sort(reverse=True)
    for score, dom, n, al, ae, u in scored[:8]:
        print(f"{dom:<28} {n:>7} {al:>11.1f} {ae:>11.2f} {u:>6.2f}")

    suspect = scored[0][1]
    print(f"\nsuspect domain: {suspect}")
    srcs = Counter(q["src"] for q in per_domain[suspect])
    print(f"source hosts: {dict(srcs)}")

    chunks = []
    for q in per_domain[suspect]:
        labels = q["name"][: -len(suspect) - 1].split(".")
        if len(labels) >= 2 and labels[0].isdigit():
            chunks.append((int(labels[0]), "".join(labels[1:])))
    chunks.sort()
    payload = "".join(c for _, c in chunks)
    print(f"reassembled {len(chunks)} chunks, {len(payload)} chars")

    decoders = {
        "base32": lambda s: base64.b32decode(s.upper() + "=" * (-len(s) % 8)),
        "base64": lambda s: base64.b64decode(s + "=" * (-len(s) % 4)),
        "hex": bytes.fromhex,
    }
    for name, fn in decoders.items():
        try:
            out = fn(payload)
            if all(32 <= b < 127 or b in (9, 10, 13) for b in out):
                print(f"\ndecoded as {name}:\n")
                print(out.decode())
                return
        except Exception:
            continue
    print("could not decode payload")


if __name__ == "__main__":
    main()
