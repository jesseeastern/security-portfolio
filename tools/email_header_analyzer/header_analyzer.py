#!/usr/bin/env python3
"""
header_analyzer.py

Parse a raw email (or just its headers) and pull out what matters when you
are deciding whether a message is phishing:

  - the Received chain, oldest hop first, with the IP of each hop
  - SPF / DKIM / DMARC results from Authentication-Results
  - From, Reply-To, Return-Path alignment checks
  - display name vs address mismatch
  - the originating IP (first hop that is not private)
  - links in the body, with the visible text next to the real target

Standard library only. Feed it an .eml file or paste headers on stdin.

Usage:
  python3 header_analyzer.py message.eml
  python3 header_analyzer.py message.eml --json
"""

import argparse
import email
import email.policy
import ipaddress
import json
import re
import sys
from email.utils import parseaddr
from html.parser import HTMLParser

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4",
)]


def is_public_ip(ip):
    """RFC 1918, loopback, link local and multicast are internal. The RFC 5737
    documentation ranges are deliberately treated as public so the sample
    messages in this repo behave like real ones."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in INTERNAL_NETS)


def parse_received(headers):
    """Received headers are added at the top as mail moves, so the last one
    listed is the first hop. We reverse them to read the path in order."""
    hops = []
    for raw in reversed(headers.get_all("Received", [])):
        flat = " ".join(raw.split())
        ips = list(dict.fromkeys(IP_RE.findall(flat)))
        m_from = re.search(r"\bfrom\s+(\S+)", flat)
        m_by = re.search(r"\bby\s+(\S+)", flat)
        hops.append({
            "from": m_from.group(1) if m_from else None,
            "by": m_by.group(1) if m_by else None,
            "ips": ips,
            "raw": flat,
        })
    return hops


def auth_results(headers):
    out = {"spf": None, "dkim": None, "dmarc": None}
    for raw in headers.get_all("Authentication-Results", []):
        for mech, result in AUTH_RE.findall(raw):
            mech = mech.lower()
            if out[mech] is None:
                out[mech] = result.lower()
    # Fall back to Received-SPF if there was no Authentication-Results.
    if out["spf"] is None:
        rs = headers.get("Received-SPF")
        if rs:
            out["spf"] = rs.split()[0].lower()
    return out


def domain_of(addr):
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else None


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append({"href": self._href, "text": " ".join(self._text).strip()})
            self._href = None


def extract_links(msg):
    links = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/html":
            try:
                html = part.get_content()
            except Exception:
                continue
            lp = LinkParser()
            lp.feed(html)
            links.extend(lp.links)
        elif ctype == "text/plain":
            try:
                text = part.get_content()
            except Exception:
                continue
            for u in URL_RE.findall(text):
                links.append({"href": u, "text": ""})
    return links


def link_findings(links):
    findings = []
    for l in links:
        href = l["href"] or ""
        text = l["text"] or ""
        host = re.sub(r"^https?://", "", href, flags=re.I).split("/")[0].lower()
        # Visible text looks like a URL but points somewhere else.
        m = URL_RE.search(text)
        if m:
            text_host = re.sub(r"^https?://", "", m.group(0), flags=re.I).split("/")[0].lower()
            if text_host and text_host != host:
                findings.append(f"link text shows {text_host} but target is {host}")
        if IP_RE.fullmatch(host.split(":")[0]):
            findings.append(f"link points at a bare IP address: {host}")
        if "@" in host:
            findings.append(f"link host contains '@' (userinfo trick): {host}")
    return findings


def analyze(msg):
    hdr = msg
    from_name, from_addr = parseaddr(hdr.get("From", ""))
    reply_name, reply_addr = parseaddr(hdr.get("Reply-To", ""))
    _, return_path = parseaddr(hdr.get("Return-Path", ""))

    hops = parse_received(hdr)
    auth = auth_results(hdr)

    origin_ip = None
    for h in hops:
        for ip in h["ips"]:
            if is_public_ip(ip):
                origin_ip = ip
                break
        if origin_ip:
            break

    findings = []
    fd = domain_of(from_addr)
    if reply_addr and domain_of(reply_addr) != fd:
        findings.append(f"Reply-To domain ({domain_of(reply_addr)}) differs from From domain ({fd})")
    if return_path and domain_of(return_path) != fd:
        findings.append(f"Return-Path domain ({domain_of(return_path)}) differs from From domain ({fd})")
    if from_name:
        m = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", from_name)
        if m and domain_of(m.group(0)) != fd:
            findings.append(f"display name contains an address ({m.group(0)}) that does not match the real sender")
    for mech in ("spf", "dkim", "dmarc"):
        if auth[mech] in ("fail", "softfail", "permerror"):
            findings.append(f"{mech.upper()} result is {auth[mech]}")
        elif auth[mech] is None:
            findings.append(f"no {mech.upper()} result recorded")

    links = extract_links(msg)
    findings.extend(link_findings(links))

    score = len(findings)
    verdict = "clean" if score == 0 else "suspicious" if score <= 2 else "likely phishing"

    return {
        "subject": hdr.get("Subject"),
        "from": {"name": from_name, "address": from_addr},
        "reply_to": reply_addr or None,
        "return_path": return_path or None,
        "date": hdr.get("Date"),
        "message_id": hdr.get("Message-ID"),
        "auth": auth,
        "origin_ip": origin_ip,
        "hops": hops,
        "links": links,
        "findings": findings,
        "verdict": verdict,
    }


def print_report(r):
    print("EMAIL HEADER ANALYSIS")
    print("=" * 60)
    print(f"Subject:      {r['subject']}")
    print(f"From:         {r['from']['name']!r} <{r['from']['address']}>")
    print(f"Reply-To:     {r['reply_to']}")
    print(f"Return-Path:  {r['return_path']}")
    print(f"Date:         {r['date']}")
    print(f"Message-ID:   {r['message_id']}")
    print(f"Origin IP:    {r['origin_ip']}")
    a = r["auth"]
    print(f"Auth:         SPF={a['spf']}  DKIM={a['dkim']}  DMARC={a['dmarc']}")
    print()
    print("Delivery path (first hop at top)")
    for i, h in enumerate(r["hops"], 1):
        ips = ", ".join(h["ips"]) or "no ip"
        print(f"  {i}. from {h['from']} by {h['by']}  [{ips}]")
    print()
    if r["links"]:
        print("Links")
        for l in r["links"]:
            shown = f'  "{l["text"]}" -> ' if l["text"] else "  "
            print(f"{shown}{l['href']}")
        print()
    print(f"Verdict: {r['verdict'].upper()}  ({len(r['findings'])} findings)")
    for f in r["findings"]:
        print(f"  - {f}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Analyze email headers for phishing indicators.")
    p.add_argument("eml", help=".eml file (use - for stdin)")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    data = sys.stdin.read() if args.eml == "-" else open(args.eml, encoding="utf-8", errors="replace").read()
    msg = email.message_from_string(data, policy=email.policy.default)
    r = analyze(msg)
    if args.json:
        print(json.dumps(r, indent=2))
    else:
        print_report(r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
