# CTF style challenges and write-ups

Three practice challenges I built, solved, and wrote up. Each folder has the challenge file, a generator so you can see exactly how it was made, a solver, and a write-up that walks through the reasoning rather than just the answer.

| # | name | category | what it exercises |
|---|---|---|---|
| 01 | [repeating_xor](01_repeating_xor/WRITEUP.md) | crypto | Hamming distance key length recovery, frequency analysis |
| 02 | [hidden_exfil](02_hidden_exfil/WRITEUP.md) | forensics / network | DNS tunnelling detection by entropy and label length, base32 reassembly |
| 03 | [obfuscated_python](03_obfuscated_python/WRITEUP.md) | reverse engineering | static unwrapping of base64 / zlib / marshal payloads, inverting a check |

To verify any of them end to end:

```
cd 01_repeating_xor && python3 make_challenge.py && python3 solve.py challenge.bin
```

## On competition results

These are self built challenges, not competition results. I keep a CTFtime profile and will link results here as they happen rather than listing anything I have not actually placed in.
