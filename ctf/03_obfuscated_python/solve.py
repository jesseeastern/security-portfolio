#!/usr/bin/env python3
"""
solve.py

Unwrap crackme.py without ever running its payload, then invert the check.

  1. Read the file as text, pull the base64 blob out with a regex.
  2. base64 -> zlib -> marshal gives a code object. Do not exec it.
  3. Walk the code object's constants to find the key string and the
     target list. Nested functions live in co_consts as code objects.
  4. The check is (ord(c) ^ key[i]) + 7 == target[i], so each plaintext
     character is chr((target[i] - 7) ^ key[i]).
"""

import base64
import marshal
import re
import sys
import types
import zlib


def unwrap(path):
    src = open(path).read()
    m = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", src)
    if not m:
        raise SystemExit("no base64 blob found")
    return marshal.loads(zlib.decompress(base64.b64decode(m.group(1))))


def walk_consts(code):
    for c in code.co_consts:
        if isinstance(c, types.CodeType):
            yield from walk_consts(c)
        else:
            yield c


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "crackme.py"
    code = unwrap(path)
    print(f"unwrapped code object: {code.co_name}, names: {code.co_names}")

    consts = list(walk_consts(code))
    key_str = next(c for c in consts if isinstance(c, str) and len(c) == 6 and c.isalnum())
    target = next(c for c in consts if isinstance(c, (list, tuple)) and len(c) > 10 and all(isinstance(x, int) for x in c))
    # The +7 is visible in the bytecode; here it is read as the smallest
    # constant integer added in the _h function. Hardcoding it would also be fine.
    offsets = sorted(c for c in consts if isinstance(c, int) and 0 < c < 32)
    offset = offsets[-1] if offsets else 7

    print(f"key string: {key_str!r}")
    print(f"offset: {offset}")
    print(f"target length: {len(target)}")

    key = [ord(c) for c in key_str]
    flag = "".join(chr((t - offset) ^ key[i % len(key)]) for i, t in enumerate(target))
    print(f"\nflag: {flag}")


if __name__ == "__main__":
    main()
