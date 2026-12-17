#!/usr/bin/env python3
"""
timeline.py

Build a single, sorted "super timeline" from several evidence sources so
you can read what happened in order instead of flipping between files.

Sources it understands out of the box:
  - syslog style logs (auth.log, syslog, secure)          --syslog FILE
  - ISO 8601 timestamped logs, first field is the time    --iso FILE
  - filesystem metadata of a directory (mtime/ctime/atime) --fs DIR
  - a CSV you wrote by hand (time,source,event)            --csv FILE

Output is CSV or a readable table, every row tagged with where it came
from. Timestamps are normalised to UTC ISO 8601.

Examples:
  python3 timeline.py --syslog auth.log --fs /home/deploy --year 2026
  python3 timeline.py --syslog auth.log --csv notes.csv --from 2026-12-14T03:00 --to 2026-12-14T04:00
  python3 timeline.py --iso dns.log --grep 203.0.113.57 --out timeline.csv
"""

import argparse
import csv
import os
import re
import sys
from datetime import datetime, timezone

SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")


def parse_iso(s):
    s = s.strip().rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def from_syslog(path, year):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            m = SYSLOG_RE.match(line.rstrip("\n"))
            if not m:
                continue
            ts = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            rows.append((ts, f"{os.path.basename(path)}:{n}", f"[{m.group(2)}] {m.group(3)}"))
    return rows


def from_iso(path):
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            parts = line.rstrip("\n").split(maxsplit=1)
            if len(parts) < 2:
                continue
            ts = parse_iso(parts[0])
            if ts is None:
                continue
            rows.append((ts, f"{os.path.basename(path)}:{n}", parts[1]))
    return rows


def from_fs(root):
    rows = []
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            for label, t in (("modified", st.st_mtime), ("changed", st.st_ctime), ("accessed", st.st_atime)):
                ts = datetime.fromtimestamp(t, tz=timezone.utc)
                rows.append((ts, "fs", f"{label} {p} ({st.st_size} bytes, mode {oct(st.st_mode & 0o777)})"))
    return rows


def from_csv(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for n, rec in enumerate(csv.DictReader(fh), 2):
            ts = parse_iso(rec.get("time", ""))
            if ts is None:
                continue
            rows.append((ts, rec.get("source") or f"{os.path.basename(path)}:{n}", rec.get("event", "")))
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description="Merge evidence sources into one timeline.")
    p.add_argument("--syslog", action="append", default=[], metavar="FILE")
    p.add_argument("--iso", action="append", default=[], metavar="FILE")
    p.add_argument("--fs", action="append", default=[], metavar="DIR")
    p.add_argument("--csv", action="append", default=[], metavar="FILE")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps")
    p.add_argument("--from", dest="t_from", help="only events at or after this time (ISO 8601)")
    p.add_argument("--to", dest="t_to", help="only events before this time (ISO 8601)")
    p.add_argument("--grep", help="only events whose text matches this regex")
    p.add_argument("--out", help="write CSV here instead of printing a table")
    args = p.parse_args(argv)

    if not (args.syslog or args.iso or args.fs or args.csv):
        p.error("give at least one source")

    rows = []
    for f in args.syslog:
        rows += from_syslog(f, args.year)
    for f in args.iso:
        rows += from_iso(f)
    for d in args.fs:
        rows += from_fs(d)
    for f in args.csv:
        rows += from_csv(f)

    t_from = parse_iso(args.t_from) if args.t_from else None
    t_to = parse_iso(args.t_to) if args.t_to else None
    pat = re.compile(args.grep) if args.grep else None
    rows = [r for r in rows
            if (t_from is None or r[0] >= t_from)
            and (t_to is None or r[0] < t_to)
            and (pat is None or pat.search(r[2]))]
    rows.sort(key=lambda r: r[0])

    if args.out:
        with open(args.out, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["time_utc", "source", "event"])
            for ts, src, ev in rows:
                w.writerow([ts.isoformat(), src, ev])
        print(f"{len(rows)} events written to {args.out}")
    else:
        for ts, src, ev in rows:
            print(f"{ts.strftime('%Y-%m-%d %H:%M:%S')}  {src:<18} {ev}")
        print(f"\n{len(rows)} events", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
