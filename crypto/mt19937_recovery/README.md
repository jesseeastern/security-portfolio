# Recovering Python's random state from its outputs

`recover_mt.py` takes 624 consecutive outputs from Python's `random` module, rebuilds the generator's full internal state, and then predicts everything it will produce next. It runs in under a millisecond.

This is a well known property of the Mersenne Twister (MT19937), the generator behind `random.random()`, `random.randint()`, `random.choice()` and friends. I wrote this version to make sure I actually understood each step rather than just repeating "don't use `random` for security".

## Reproduce it

```
python3 recover_mt.py --seed 42
```

```
victim seed: 42
untemper(temper(x)) == x: ok
recovered 624 state words in 0.7 ms

checking the next 10 outputs:
   1. victim=1071722055  clone=1071722055  match
   2. victim=2864457210  clone=2864457210  match
   ...
higher level API:
  random()             victim=0.5598835191438697     clone=0.5598835191438697     match
  randint(1, 10**9)    victim=939215633              clone=939215633              match
  choice(hex)          victim='d'                    clone='d'                    match

result: state fully recovered, all predictions correct
```

Omit `--seed` and the victim is seeded from `os.urandom`; the result is the same.

## Why it works

MT19937 holds 624 words of 32 bits. On every call it takes the next word, runs it through a fixed "tempering" function, and returns the result. Tempering is four lines:

```
y ^= y >> 11
y ^= (y << 7)  & 0x9D2C5680
y ^= (y << 15) & 0xEFC60000
y ^= y >> 18
```

Each line is an XOR of a value with a shifted copy of itself. The shift leaves some bits untouched (the top bits for a right shift, the bottom bits for a left shift), and those untouched bits let you reconstruct the rest a few bits at a time. So each line is invertible, which means the whole function is invertible. `untemper()` in the script is the inverse, built from two small helpers.

Untemper 624 outputs and you hold the full state. Python's `Random.setstate()` accepts exactly that, so the clone is a real `Random` object and tracks the victim through `random()`, `randint()`, `choice()`, `shuffle()` and everything else that sits on top of `getrandbits`.

## What this means in practice

- Anything an attacker can observe 624 outputs of, and that is generated with `random`, should be assumed predictable. Fewer outputs are needed in some situations, but 624 is the clean, no assumptions case.
- `random.seed()` with time or a small integer is even worse; you do not need the outputs, you just try the seeds.
- The fix is `secrets` (`secrets.token_hex`, `secrets.token_urlsafe`, `secrets.choice`) or `os.urandom`. These read from the operating system's CSPRNG and cannot be rebuilt from output.

The script is purely a demonstration against a generator it created itself. It does not touch anything outside the process.

## Files

- `recover_mt.py` : the recovery and self test
- `../../tests/test_mt19937.py` : unit tests for `temper`, `untemper` and the clone
