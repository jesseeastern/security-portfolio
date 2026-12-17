#!/usr/bin/env python3
"""
ssh_triage.py

Quick triage of Linux auth logs (auth.log / secure) for SSH brute force
and credential stuffing activity. No dependencies beyond the standard library.

What it does:
  - parses sshd lines for failed and accepted logins
  - groups failures by source IP and by targeted username
  - flags IPs that cross a failure threshold inside a sliding window
  - flags the dangerous case: an IP with many failures followed by a success
  - prints a plain text report or JSON

Usage:
  python3 ssh_triage.py /var/log/auth.log
  python3 ssh_triage.py auth.log --threshold 10 --window 300 --json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

# Classic syslog format: "Dec 14 03:12:07 host sshd[1234]: message"
LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)

FAILED_RE = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
INVALID_RE = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.]+)")


def parse_ts(raw, year):
    """Syslog timestamps have no year, so the caller supplies one."""
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_log(lines, year):
    events = []
    for line in lines:
        m = LINE_RE.match(line.rstrip("\n"))
        if not m:
            continue
        ts = parse_ts(m.group("ts"), year)
        msg = m.group("msg")

        f = FAILED_RE.search(msg)
        if f:
            events.append({
                "ts": ts, "kind": "failed", "user": f.group("user"),
                "ip": f.group("ip"), "method": f.group("method"),
                "invalid_user": bool(f.group("invalid")),
            })
            continue

        a = ACCEPTED_RE.search(msg)
        if a:
            events.append({
                "ts": ts, "kind": "accepted", "user": a.group("user"),
                "ip": a.group("ip"), "method": a.group("method"),
                "invalid_user": False,
            })
            continue

        i = INVALID_RE.search(msg)
        if i:
            events.append({
                "ts": ts, "kind": "invalid", "user": i.group("user") or "<empty>",
                "ip": i.group("ip"), "method": None, "invalid_user": True,
            })
    return events


def sliding_window_hits(timestamps, threshold, window_seconds):
    """Return True if `threshold` events ever land inside `window_seconds`."""
    timestamps = sorted(timestamps)
    left = 0
    for right in range(len(timestamps)):
        while (timestamps[right] - timestamps[left]).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 >= threshold:
            return True
    return False


def analyze(events, threshold, window):
    by_ip = defaultdict(list)
    by_user = defaultdict(int)
    accepted = []

    invalid_user_probes = 0
    for e in events:
        if e["kind"] == "failed":
            by_ip[e["ip"]].append(e)
            by_user[e["user"]] += 1
        elif e["kind"] == "invalid":
            # "Invalid user" is normally followed by a "Failed password for
            # invalid user" line for the same attempt, so it is only counted
            # here as a probe, not as a second failure.
            invalid_user_probes += 1
        elif e["kind"] == "accepted":
            accepted.append(e)

    brute_force_ips = []
    for ip, evs in by_ip.items():
        times = [e["ts"] for e in evs]
        if sliding_window_hits(times, threshold, window):
            users = sorted({e["user"] for e in evs})
            brute_force_ips.append({
                "ip": ip,
                "failures": len(evs),
                "distinct_users": len(users),
                "sample_users": users[:10],
                "first_seen": min(times).isoformat(),
                "last_seen": max(times).isoformat(),
            })
    brute_force_ips.sort(key=lambda r: r["failures"], reverse=True)

    # The one that matters most: failures then a success from the same IP.
    flagged = {r["ip"] for r in brute_force_ips}
    success_after_failures = []
    for a in accepted:
        prior = [e for e in by_ip.get(a["ip"], []) if e["ts"] <= a["ts"]]
        if a["ip"] in flagged or len(prior) >= 3:
            success_after_failures.append({
                "ip": a["ip"],
                "user": a["user"],
                "method": a["method"],
                "time": a["ts"].isoformat(),
                "failures_before_success": len(prior),
            })

    top_users = sorted(by_user.items(), key=lambda kv: kv[1], reverse=True)[:15]

    return {
        "summary": {
            "total_events": len(events),
            "failed_attempts": sum(len(v) for v in by_ip.values()),
            "invalid_user_probes": invalid_user_probes,
            "accepted_logins": len(accepted),
            "unique_failing_ips": len(by_ip),
            "brute_force_sources": len(brute_force_ips),
        },
        "brute_force_sources": brute_force_ips,
        "success_after_failures": success_after_failures,
        "most_targeted_users": [{"user": u, "failures": n} for u, n in top_users],
        "accepted_logins": [
            {"ip": a["ip"], "user": a["user"], "method": a["method"], "time": a["ts"].isoformat()}
            for a in accepted
        ],
    }


def print_report(result):
    s = result["summary"]
    print("SSH TRIAGE REPORT")
    print("=" * 60)
    print(f"Events parsed:        {s['total_events']}")
    print(f"Failed attempts:      {s['failed_attempts']}")
    print(f"Invalid user probes:  {s['invalid_user_probes']}")
    print(f"Accepted logins:      {s['accepted_logins']}")
    print(f"Unique failing IPs:   {s['unique_failing_ips']}")
    print(f"Brute force sources:  {s['brute_force_sources']}")
    print()

    if result["success_after_failures"]:
        print("!! SUCCESSFUL LOGIN AFTER REPEATED FAILURES (investigate first)")
        for r in result["success_after_failures"]:
            print(f"   {r['time']}  {r['ip']:<16} user={r['user']:<12} "
                  f"method={r['method']}  failures before={r['failures_before_success']}")
        print()

    if result["brute_force_sources"]:
        print("Brute force sources")
        print(f"   {'IP':<16} {'fails':>6} {'users':>6}  window")
        for r in result["brute_force_sources"]:
            print(f"   {r['ip']:<16} {r['failures']:>6} {r['distinct_users']:>6}  "
                  f"{r['first_seen']} to {r['last_seen']}")
        print()

    if result["most_targeted_users"]:
        print("Most targeted usernames")
        for r in result["most_targeted_users"]:
            print(f"   {r['user']:<20} {r['failures']}")
        print()

    if result["accepted_logins"]:
        print("All accepted logins")
        for r in result["accepted_logins"]:
            print(f"   {r['time']}  {r['ip']:<16} {r['user']:<12} {r['method']}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Triage SSH auth logs for brute force activity.")
    p.add_argument("logfile", help="path to auth.log or secure (use - for stdin)")
    p.add_argument("--threshold", type=int, default=5,
                   help="failures inside the window to flag an IP (default 5)")
    p.add_argument("--window", type=int, default=600,
                   help="window size in seconds (default 600)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year to assume for syslog timestamps")
    p.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = p.parse_args(argv)

    if args.logfile == "-":
        lines = sys.stdin.readlines()
    else:
        with open(args.logfile, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()

    events = parse_log(lines, args.year)
    result = analyze(events, args.threshold, args.window)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
