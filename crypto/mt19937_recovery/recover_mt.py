#!/usr/bin/env python3
"""
recover_mt.py

Recover the full internal state of Python's random module (MT19937) from
624 consecutive 32-bit outputs, then predict every future output.

This is the standard demonstration of why random.random() must never be
used for tokens, session IDs, password reset links, or anything else an
attacker benefits from guessing. The maths is not new; the point of this
file is that you can run it and watch it work.

How it works:
  1. MT19937 keeps 624 32-bit words of state.
  2. Each output is one state word passed through a "tempering" function
     (a fixed sequence of shifts, masks and XORs).
  3. Tempering is a bijection on 32-bit integers, so it can be inverted.
  4. Untemper 624 consecutive outputs and you have the whole state.
  5. Load that state into a fresh Random object and it is a clone.

Run:
  python3 recover_mt.py            # self test with a random seed
  python3 recover_mt.py --seed 42  # reproducible run
"""

import argparse
import random
import time

N = 624
MASK32 = 0xFFFFFFFF


def temper(y):
    """The tempering step MT19937 applies to each state word before output."""
    y ^= (y >> 11)
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= (y >> 18)
    return y & MASK32


def undo_right_shift_xor(y, shift):
    """Invert y ^= y >> shift. The top `shift` bits are untouched, so we
    recover the value from the top down, `shift` bits at a time."""
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ (result >> shift)
    return result & MASK32


def undo_left_shift_xor_mask(y, shift, mask):
    """Invert y ^= (y << shift) & mask. The bottom `shift` bits are untouched,
    so we recover from the bottom up."""
    result = y
    for _ in range(32 // shift + 1):
        result = y ^ ((result << shift) & mask)
    return result & MASK32


def untemper(y):
    y = undo_right_shift_xor(y, 18)
    y = undo_left_shift_xor_mask(y, 15, 0xEFC60000)
    y = undo_left_shift_xor_mask(y, 7, 0x9D2C5680)
    y = undo_right_shift_xor(y, 11)
    return y


def clone_from_outputs(outputs):
    """Given 624 consecutive getrandbits(32) outputs, return a Random object
    whose future outputs match the original generator."""
    if len(outputs) != N:
        raise ValueError(f"need exactly {N} outputs, got {len(outputs)}")
    state = [untemper(o) for o in outputs]
    clone = random.Random()
    # Python's state tuple: (version, (624 words + index), gauss_next)
    clone.setstate((3, tuple(state) + (N,), None))
    return clone


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=None, help="seed for the victim generator")
    p.add_argument("--predict", type=int, default=10, help="how many future values to check")
    args = p.parse_args(argv)

    seed = args.seed if args.seed is not None else random.SystemRandom().getrandbits(64)
    print(f"victim seed: {seed}")

    victim = random.Random(seed)

    # Sanity check that untemper really inverts temper on a few values.
    for v in (0, 1, 0xDEADBEEF, MASK32, 123456789):
        assert untemper(temper(v)) == v, "untemper is broken"
    print("untemper(temper(x)) == x: ok")

    t0 = time.perf_counter()
    observed = [victim.getrandbits(32) for _ in range(N)]
    clone = clone_from_outputs(observed)
    t1 = time.perf_counter()
    print(f"recovered 624 state words in {(t1 - t0) * 1000:.1f} ms")

    print(f"\nchecking the next {args.predict} outputs:")
    all_ok = True
    for i in range(args.predict):
        real = victim.getrandbits(32)
        guess = clone.getrandbits(32)
        ok = real == guess
        all_ok &= ok
        print(f"  {i + 1:>2}. victim={real:>10}  clone={guess:>10}  {'match' if ok else 'MISMATCH'}")

    # It also predicts the higher level API, since random.random() and
    # randint() are built from getrandbits.
    print("\nhigher level API:")
    for name, fn in (("random()", lambda r: r.random()),
                     ("randint(1, 10**9)", lambda r: r.randint(1, 10 ** 9)),
                     ("choice(hex)", lambda r: r.choice("0123456789abcdef"))):
        real, guess = fn(victim), fn(clone)
        ok = real == guess
        all_ok &= ok
        print(f"  {name:<20} victim={real!r:<22} clone={guess!r:<22} {'match' if ok else 'MISMATCH'}")

    print("\nresult:", "state fully recovered, all predictions correct" if all_ok else "FAILED")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
