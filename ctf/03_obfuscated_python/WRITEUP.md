# 03: Obfuscated Python crackme

**Category:** reverse engineering
**Files:** `crackme.py` (the target), `solve.py`, `make_challenge.py`

Note: `crackme.py` contains marshalled bytecode, which is tied to the Python version that produced it (3.13 here). If you are on a different version, run `make_challenge.py` first to rebuild it for yours. The solver works either way.

## The challenge

A two line script that asks for a password:

```python
import base64,zlib,marshal
exec(marshal.loads(zlib.decompress(base64.b64decode('eNp1U91P01AUP7cfo2uH...'))))
```

```
$ python3 crackme.py
password: test
nope
```

This base64 / zlib / marshal / exec stack is what a lot of low effort Python "protection" looks like, and also what a lot of low effort Python droppers look like. The approach is the same for both.

## Solving it

The rule I set myself: do not run the payload. In a CTF it is harmless, but the habit matters when the sample came from a mailbox.

**Unwrap statically.** The three layers undo in the obvious order: base64 decode, zlib decompress, `marshal.loads`. That yields a code object, which is just data. Nothing executes.

**Look at the constants.** A code object's `co_consts` holds every literal the function uses, and nested functions appear there as more code objects. Walking that tree turns up three interesting things: a six character string `'pa1m3r'`, a list of 48 integers, and a small integer `7`. The names tuple (`_k`, `_h`, `_T`, `check`) tells the story without needing a disassembler: `_k` returns the key, `_h` hashes the input, `_T` is the expected result.

**Read the transform.** `dis.dis()` on `_h` shows the loop body is `(ord(c) ^ k[i % len(k)]) + 7`. That is a bijection per character, so it inverts directly: subtract 7, XOR with the key byte.

```
$ python3 solve.py crackme.py
key string: 'pa1m3r'
offset: 7
target length: 48

flag: FLAG{static_beats_dynamic_when_it_is_this_small}
```

```
$ python3 crackme.py 'FLAG{static_beats_dynamic_when_it_is_this_small}'
correct, well done
```

## Notes

- `marshal` output is version specific. The solver and the crackme need the same minor version of Python. Real samples sometimes rely on this by accident; the sandbox has the wrong interpreter and the analyst assumes the file is corrupt.
- A dynamic shortcut exists: replace `exec` with `print` (or patch `builtins.exec` to dump the code object) and read the source. That is faster but it means running attacker controlled bytes up to the exec call, which is fine for this toy and a bad habit otherwise.
- For anything larger than this, `dis` plus a decompiler (`pycdc`, `decompyle3` where it supports the version) does the heavy lifting. Here the constants alone gave it away.
