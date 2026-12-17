# How much does a slow password hash actually buy you?

A reproducible measurement, not an opinion. `kdf_bench.py` times a single password hash under several algorithms and settings, then projects how long it would take one CPU core at that speed to exhaust three common guess spaces. Everything is standard library (`hashlib`), so it runs on any Python 3 install.

## Run it

```
python3 kdf_bench.py
```

Takes about five seconds. `results_example.txt` is the output from the machine I ran it on (2 vCPU x86_64, Python 3.13). Your absolute numbers will differ; the ratios will not.

## Results

| algorithm | per hash | hashes/s | rockyou (14.3M) | 8 lowercase | 8 mixed + digits |
|---|---|---|---|---|---|
| md5 | 0.4 us | ~2.7M | 5 s | 21 h | 2.6 years |
| sha256 | 0.3 us | ~3.2M | 4 s | 18 h | 2.1 years |
| pbkdf2_sha256, 1,000 iters | 0.1 ms | ~7,800 | 30 min | 308 days | 880 years |
| pbkdf2_sha256, 100,000 iters | 12.7 ms | 79 | 2.1 days | 84 years | 87,000 years |
| pbkdf2_sha256, 600,000 iters | 76.6 ms | 13 | 12.7 days | 507 years | 530,000 years |
| scrypt n=2^14 r=8 | 25 ms | 40 | 4.2 days | 166 years | 174,000 years |
| scrypt n=2^17 r=8 | 270 ms | 4 | 45 days | 1,790 years | 1.9M years |

(Full table in `results_example.txt`.)

## What I take from it

**Raw hashes are not password storage.** A single core clears the whole rockyou list against one MD5 or SHA-256 hash in about five seconds. A GPU rig does it tens of thousands of times faster than that. Salting stops precomputation; it does nothing about speed.

**The iteration count is the whole point of PBKDF2.** Going from 1,000 to 600,000 iterations is a 600x slowdown for the attacker and exactly the same slowdown for the defender, except the defender only does it once per login. 600,000 is the OWASP recommendation for PBKDF2-HMAC-SHA256 at the time of writing, and on this machine it costs 77 ms per login, which nobody will notice.

**scrypt and Argon2 add a memory cost that PBKDF2 lacks.** PBKDF2 is pure compute, so GPUs and ASICs parallelise it well. scrypt at n=2^17 uses 128 MB per hash, which sharply limits how many guesses fit on a GPU at once. The table only shows the CPU time side of that; the memory side is where the real advantage is. Argon2id is not in the standard library so it is not in this script, but it is the current first choice for new systems.

**The guess space still matters more than the algorithm.** Look across any row: the jump from "8 lowercase letters" to "8 mixed case and digits" is 200x, and a passphrase from a wordlist is worse still. Slow hashing buys time for users with weak passwords; it does not rescue them. Enforce length, check against breached password lists, and then pick a slow hash.

## Method notes

- Each row is the median of repeated timings after a warm up, so a scheduler blip does not skew a number.
- Slow algorithms are sampled fewer times to keep the script fast; the median is still stable.
- Projections assume a single core and no hardware acceleration. They are a lower bound on attacker capability by a large margin on the fast rows and by a smaller margin on the memory hard rows.
- The guess spaces are illustrative. rockyou is used because it is the list every cracking tutorial starts with.
