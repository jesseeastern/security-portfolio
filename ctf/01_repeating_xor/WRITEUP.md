# 01: Repeating-key XOR

**Category:** crypto
**Files:** `challenge.bin` (the ciphertext), `solve.py` (my solver), `make_challenge.py` (how the challenge was built, so you can verify there is no trick)

## The challenge

`challenge.bin` is 680 bytes of what looks like noise. The only hint is the category. No key, no key length.

```
$ xxd challenge.bin | head -3
00000000: 2459 5300 0144 1a44 0d5c 414f 065a 5d0a  $YS..D.D.\AO.Z].
00000010: 0057 0c0e 050c 4b55 160e 5d5c 4042 0d5c  .W....KU..]\@B.\
```

## Solving it

Repeating-key XOR means byte `i` of the plaintext was XORed with byte `i mod k` of a `k` byte key. If I can find `k`, the problem breaks into `k` separate single-byte XOR problems, and single-byte XOR falls to letter frequency.

**Step 1, find the key length.** For each candidate `k` from 2 to 40, take the first six `k` byte blocks of the ciphertext and compute the average Hamming distance (number of differing bits) between pairs, divided by `k`. When `k` is right, each pair of blocks was XORed with the same key, so the key cancels out and what is left is the distance between two chunks of English text, which is low (around 2 to 3 bits per byte). When `k` is wrong the key does not cancel and the distance looks random (around 4 bits per byte).

```
likely key lengths: [28, 7, 35]
```

28 and 35 are multiples of 7. That is expected: a key repeated four times is still a valid 28 byte key. The solver handles this by collapsing the recovered key to its shortest repeating period at the end.

**Step 2, crack each column.** Taking every 7th byte starting at offset 0 gives a stream that was XORed with key byte 0. Try all 256 values, XOR the stream, and score the result by English letter frequency (with a heavy penalty for control characters). The best score wins. Repeat for offsets 1 to 6.

**Step 3, read the flag.**

```
$ python3 solve.py challenge.bin
likely key lengths: [28, 7, 35]
key: b'm0nct0n' (length 7)

Incident notes, draft three.
...
Reference for the exercise: FLAG{repeating_xor_is_not_encryption}
```

## What I learned

- The Hamming distance trick is less magic than it looks once you see that XOR with the same key cancels. It also fails on short ciphertexts because six blocks of 40 bytes is 240 bytes minimum; the solver stops at whatever length still fits.
- Scoring needs to tolerate punctuation and newlines or it picks keys that produce all lowercase gibberish. The first version of my scorer did exactly that.
- Multiples of the key length score as well as the key length itself. Collapsing to the shortest period is a two line fix that I missed on the first pass.
