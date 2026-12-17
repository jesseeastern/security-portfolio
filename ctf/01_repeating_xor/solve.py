#!/usr/bin/env python3
"""
solve.py

Break a repeating-key XOR cipher with no knowledge of the key or its length.

Approach (the classic one from Cryptopals set 1):
  1. Guess the key length by Hamming distance between consecutive blocks.
     The right length gives the lowest normalised distance because same-key
     bytes of English text differ in fewer bits than random bytes do.
  2. Split the ciphertext into one stream per key byte. Each stream is a
     single-byte XOR, which falls to frequency analysis.
  3. Score each candidate byte by how English the result looks.

Usage:
  python3 solve.py challenge.bin
"""

import sys
from itertools import combinations

# Relative letter frequencies in English, plus space. Good enough for scoring.
FREQ = {
    'a': 8.2, 'b': 1.5, 'c': 2.8, 'd': 4.3, 'e': 12.7, 'f': 2.2, 'g': 2.0,
    'h': 6.1, 'i': 7.0, 'j': 0.15, 'k': 0.77, 'l': 4.0, 'm': 2.4, 'n': 6.7,
    'o': 7.5, 'p': 1.9, 'q': 0.095, 'r': 6.0, 's': 6.3, 't': 9.1, 'u': 2.8,
    'v': 0.98, 'w': 2.4, 'x': 0.15, 'y': 2.0, 'z': 0.074, ' ': 13.0,
}


def english_score(data):
    score = 0.0
    for b in data:
        c = chr(b).lower()
        if c in FREQ:
            score += FREQ[c]
        elif b in (10, 13, 44, 46, 39, 58, 45, 95, 123, 125) or 48 <= b <= 57:
            score += 0.5          # newline, punctuation, digits, braces: fine
        elif b < 32 or b > 126:
            score -= 20           # control or high bytes: almost certainly wrong
    return score


def hamming(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def guess_key_length(ct, lo=2, hi=40, blocks=6):
    results = []
    for k in range(lo, hi + 1):
        chunks = [ct[i * k:(i + 1) * k] for i in range(blocks)]
        if len(chunks[-1]) < k:
            break
        pairs = list(combinations(chunks, 2))
        d = sum(hamming(a, b) for a, b in pairs) / len(pairs) / k
        results.append((d, k))
    results.sort()
    return [k for _, k in results[:3]]


def crack_single_byte(stream):
    best = (float("-inf"), 0)
    for key in range(256):
        pt = bytes(b ^ key for b in stream)
        s = english_score(pt)
        if s > best[0]:
            best = (s, key)
    return best[1]


def shortest_period(key):
    """Multiples of the true key length score just as well, so collapse
    'abcabc' back to 'abc'."""
    for n in range(1, len(key) + 1):
        if len(key) % n == 0 and key[:n] * (len(key) // n) == key:
            return key[:n]
    return key


def crack(ct):
    best = None
    for klen in guess_key_length(ct):
        key = bytes(crack_single_byte(ct[i::klen]) for i in range(klen))
        pt = bytes(b ^ key[i % klen] for i, b in enumerate(ct))
        s = english_score(pt)
        if best is None or s > best[0]:
            best = (s, key, pt)
    return shortest_period(best[1]), best[2]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "challenge.bin"
    ct = open(path, "rb").read()
    candidates = guess_key_length(ct)
    print(f"likely key lengths: {candidates}")
    key, pt = crack(ct)
    print(f"key: {key!r} (length {len(key)})\n")
    print(pt.decode(errors="replace"))


if __name__ == "__main__":
    main()
