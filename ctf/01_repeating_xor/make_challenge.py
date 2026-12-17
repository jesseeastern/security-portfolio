#!/usr/bin/env python3
"""Generates challenge.bin: an English passage XORed with a repeating 7-byte key.
Run once; the output is committed so the solver can be checked against it."""
import os

KEY = b"m0nct0n"
FLAG = "FLAG{repeating_xor_is_not_encryption}"

TEXT = f"""Incident notes, draft three.

The web server was reachable from the internet on port 22 and the deploy account
had a password that appeared in the first thousand lines of a public wordlist. The
attacker needed six minutes. Once inside they added an SSH key, dropped a cron
entry that called home every ten minutes, and cleared their shell history on the
way out. They did not clear the auth log, which is how we found all of this.

Lessons: keys only on internet facing hosts, fail2ban or equivalent, and alert on
any change to authorized_keys or a user crontab.

Reference for the exercise: {FLAG}
"""


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "challenge.bin"), "wb") as fh:
        fh.write(xor(TEXT.encode(), KEY))
    print("wrote challenge.bin")
