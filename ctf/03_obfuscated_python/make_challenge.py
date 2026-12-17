#!/usr/bin/env python3
"""
Builds crackme.py: a small password checker obfuscated the way cheap
droppers and "protected" scripts usually are: base64 of zlib of marshal'd
bytecode, exec'd at runtime, with the real check hidden behind a few layers
of arithmetic. The generated file is harmless; it only prints a message.
"""
import base64
import marshal
import os
import zlib

FLAG = "FLAG{static_beats_dynamic_when_it_is_this_small}"

INNER = r'''
import sys
def _k():
    return [ord(c) for c in "pa1m3r"]
def _h(s):
    k = _k()
    out = []
    for i, c in enumerate(s):
        out.append((ord(c) ^ k[i % len(k)]) + 7)
    return out
_T = __TARGET__
def check(p):
    return _h(p) == _T
if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else input("password: ")
    print("correct, well done" if check(p) else "nope")
'''


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    k = [ord(c) for c in "pa1m3r"]
    target = [(ord(c) ^ k[i % len(k)]) + 7 for i, c in enumerate(FLAG)]
    src = INNER.replace('__TARGET__', repr(target))
    code = compile(src, "<crackme>", "exec")
    blob = base64.b64encode(zlib.compress(marshal.dumps(code), 9)).decode()
    wrapped = (
        "import base64,zlib,marshal\n"
        f"exec(marshal.loads(zlib.decompress(base64.b64decode({blob!r}))))\n"
    )
    with open(os.path.join(here, "crackme.py"), "w") as fh:
        fh.write(wrapped)
    print("wrote crackme.py")


if __name__ == "__main__":
    main()
