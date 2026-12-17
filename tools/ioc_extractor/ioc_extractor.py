#!/usr/bin/env python3
"""
ioc_extractor.py

Pull indicators of compromise out of any text: threat reports, incident
notes, pasted logs, email bodies. Handles the usual defanging styles
(hxxp, [.], (.), {.}, [at]) and can re-defang on output so the result is
safe to paste into a ticket.

Indicator types:
  ipv4, ipv6, domain, url, email, md5, sha1, sha256, cve, mitre_technique

Usage:
  python3 ioc_extractor.py report.txt
  python3 ioc_extractor.py report.txt --defang --json
  cat notes.md | python3 ioc_extractor.py - --csv
"""

import argparse
import csv
import ipaddress
import json
import re
import sys

# A short list of TLDs is used to cut down on false positive "domains" like
# file names (report.docx) and version strings. Extend as needed.
TLDS = (
    "com net org io co uk ca de fr ru cn in au br jp nl se ch it es pl eu "
    "info biz xyz top site online tech dev app cloud me tv cc ws pw link click "
    "email example test invalid local onion ly to gg su ir kr tk ml cf ga gq"
).split()

PATTERNS = {
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ipv6": re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", re.I),
    "url": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>)\]]+", re.I),
    "email": re.compile(r"\b[\w.+-]+@(?:[\w-]+\.)+[a-z]{2,}\b", re.I),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(" + "|".join(TLDS) + r")\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "mitre_technique": re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
}


def refang(text):
    """Undo the common ways people neuter indicators in reports."""
    t = text
    t = re.sub(r"hxxps?://", lambda m: m.group(0).replace("xx", "tt").replace("XX", "tt"), t, flags=re.I)
    t = re.sub(r"\[(?:\.|dot)\]", ".", t, flags=re.I)
    t = re.sub(r"\((?:\.|dot)\)", ".", t, flags=re.I)
    t = re.sub(r"\{(?:\.|dot)\}", ".", t, flags=re.I)
    t = re.sub(r"\s+dot\s+", ".", t, flags=re.I)
    t = re.sub(r"\[(?:@|at)\]", "@", t, flags=re.I)
    t = re.sub(r"\((?:@|at)\)", "@", t, flags=re.I)
    t = re.sub(r"\[:\]", ":", t)
    t = re.sub(r"\[://\]", "://", t)
    return t


def defang(value, kind):
    if kind in ("url",):
        value = re.sub(r"^http", "hxxp", value, flags=re.I)
        value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    if kind in ("url", "domain", "ipv4", "email"):
        value = value.replace(".", "[.]")
    if kind == "email":
        value = value.replace("@", "[at]")
    return value


def valid_ipv4(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def valid_ipv6(s):
    try:
        ipaddress.IPv6Address(s)
        return True
    except ValueError:
        return False


def extract(text, include_private=False):
    text = refang(text)
    found = {k: set() for k in PATTERNS}

    for m in PATTERNS["url"].finditer(text):
        found["url"].add(m.group(0).rstrip(".,;"))
    for m in PATTERNS["email"].finditer(text):
        found["email"].add(m.group(0).lower())

    for m in PATTERNS["ipv4"].finditer(text):
        ip = m.group(0)
        if not valid_ipv4(ip):
            continue
        if not include_private and ipaddress.IPv4Address(ip).is_private and not ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")):
            continue
        found["ipv4"].add(ip)

    for m in PATTERNS["ipv6"].finditer(text):
        if valid_ipv6(m.group(0)):
            found["ipv6"].add(m.group(0).lower())

    for m in PATTERNS["domain"].finditer(text):
        d = m.group(0).lower()
        # Skip anything that is really part of an email or URL we already have.
        if any(d in e for e in found["email"]):
            continue
        found["domain"].add(d)

    # Hashes: check longest first and do not let a sha256 also register as md5.
    taken = set()
    for kind in ("sha256", "sha1", "md5"):
        for m in PATTERNS[kind].finditer(text):
            h = m.group(0).lower()
            if any(h in t for t in taken):
                continue
            # Pure digit strings of these lengths are almost never hashes.
            if h.isdigit():
                continue
            found[kind].add(h)
            taken.add(h)

    for kind in ("cve", "mitre_technique"):
        for m in PATTERNS[kind].finditer(text):
            found[kind].add(m.group(0).upper())

    return {k: sorted(v) for k, v in found.items() if v}


def main(argv=None):
    p = argparse.ArgumentParser(description="Extract IOCs from text.")
    p.add_argument("source", help="file to read (use - for stdin)")
    p.add_argument("--defang", action="store_true", help="defang output so it is safe to paste")
    p.add_argument("--include-private", action="store_true", help="keep RFC 1918 addresses")
    p.add_argument("--json", action="store_true")
    p.add_argument("--csv", action="store_true")
    args = p.parse_args(argv)

    text = sys.stdin.read() if args.source == "-" else open(args.source, encoding="utf-8", errors="replace").read()
    result = extract(text, include_private=args.include_private)

    if args.defang:
        result = {k: [defang(v, k) for v in vs] for k, vs in result.items()}

    if args.json:
        print(json.dumps(result, indent=2))
    elif args.csv:
        w = csv.writer(sys.stdout)
        w.writerow(["type", "value"])
        for k, vs in result.items():
            for v in vs:
                w.writerow([k, v])
    else:
        total = sum(len(v) for v in result.values())
        print(f"{total} indicators found")
        for k, vs in result.items():
            print(f"\n[{k}] ({len(vs)})")
            for v in vs:
                print(f"  {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
