#!/usr/bin/env python3
"""
Builds dns.log: a synthetic DNS query log where one host is exfiltrating a
file through subdomain labels. Everything is seeded so the file is stable.
"""
import base64
import os
import random

SEED = 7
FLAG = "FLAG{dns_is_a_covert_channel}"
SECRET = f"""customer export, do not share
acct,balance
1001,4820.11
1002,310.00
1003,99210.45
{FLAG}
"""

NORMAL_DOMAINS = [
    "www.google.com", "safebrowsing.googleapis.com", "github.com", "api.github.com",
    "www.microsoft.com", "login.microsoftonline.com", "outlook.office365.com",
    "update.cibc.com", "www.cibc.com", "cdn.jsdelivr.net", "pypi.org", "files.pythonhosted.org",
    "www.reddit.com", "slack.com", "wss-primary.slack.com", "ubuntu.com", "archive.ubuntu.com",
    "security.ubuntu.com", "ntp.ubuntu.com", "www.wikipedia.org",
]
HOSTS = ["10.20.1.11", "10.20.1.12", "10.20.1.15", "10.20.1.22", "10.20.1.31"]
EXFIL_HOST = "10.20.1.22"
EXFIL_DOMAIN = "cdn-metrics-sync.xyz"


def main():
    rng = random.Random(SEED)
    here = os.path.dirname(os.path.abspath(__file__))

    payload = base64.b32encode(SECRET.encode()).decode().rstrip("=").lower()
    chunks = [payload[i:i + 40] for i in range(0, len(payload), 40)]

    lines = []
    t = 9 * 3600 + 14 * 60 + 3   # 09:14:03
    exfil_idx = 0
    for i in range(900):
        t += rng.randint(0, 3)
        hh, mm, ss = t // 3600, (t % 3600) // 60, t % 60
        ts = f"2026-12-15T{hh:02d}:{mm:02d}:{ss:02d}Z"
        if exfil_idx < len(chunks) and i > 120 and rng.random() < 0.08:
            q = f"{exfil_idx:03d}.{chunks[exfil_idx]}.{EXFIL_DOMAIN}"
            lines.append(f"{ts} {EXFIL_HOST} query TXT {q} NOERROR\n")
            exfil_idx += 1
        else:
            h = rng.choice(HOSTS)
            d = rng.choice(NORMAL_DOMAINS)
            qt = rng.choice(["A", "A", "A", "AAAA", "HTTPS"])
            lines.append(f"{ts} {h} query {qt} {d} NOERROR\n")
    assert exfil_idx == len(chunks), "not all chunks sent; raise the line count"

    with open(os.path.join(here, "dns.log"), "w") as fh:
        fh.writelines(lines)
    print(f"wrote {len(lines)} lines, {len(chunks)} exfil queries")


if __name__ == "__main__":
    main()
