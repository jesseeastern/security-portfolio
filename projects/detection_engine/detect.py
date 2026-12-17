#!/usr/bin/env python3
"""
detect.py

A small detection engine that runs rules against newline delimited JSON
events, the kind of thing you get from auditd, Sysmon, osquery, cloud
audit logs or an EDR export. Think of it as a scaled down Sigma: enough
to express real detections, small enough to read in one sitting.

Rule format (JSON, one object per file in rules/):

{
  "id": "ssh-success-after-failures",
  "title": "SSH login success after repeated failures from same source",
  "severity": "high",
  "mitre": ["T1110.003"],
  "where": {"event": "ssh_login"},                 # pre-filter, field match
  "match": {"outcome": "success"},                 # the event that fires
  "preceded_by": {                                 # optional: correlation
    "match": {"outcome": "failure"},
    "same": ["src_ip"],
    "count": 5,
    "within_seconds": 600
  },
  "description": "..."
}

Field matching supports:
  "field": "value"                exact
  "field": ["a", "b"]             any of
  "field|contains": "x"           substring
  "field|startswith": "x"
  "field|endswith": "x"
  "field|re": "regex"
  "field|gt": 10  / "field|lt": 10
  "field|exists": true

Dotted paths reach into nested objects: "process.name".

Usage:
  python3 detect.py --rules rules/ --events sample_events.jsonl
  python3 detect.py --rules rules/ --events sample_events.jsonl --json
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timezone

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def get_field(event, path):
    cur = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def field_matches(event, key, expected):
    if "|" in key:
        path, op = key.rsplit("|", 1)
    else:
        path, op = key, "eq"
    actual = get_field(event, path)

    if op == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False

    if op == "eq":
        if isinstance(expected, list):
            return actual in expected
        return actual == expected
    s = str(actual)
    if op == "contains":
        return str(expected).lower() in s.lower()
    if op == "startswith":
        return s.lower().startswith(str(expected).lower())
    if op == "endswith":
        return s.lower().endswith(str(expected).lower())
    if op == "re":
        return re.search(expected, s) is not None
    if op == "gt":
        try:
            return float(actual) > float(expected)
        except (TypeError, ValueError):
            return False
    if op == "lt":
        try:
            return float(actual) < float(expected)
        except (TypeError, ValueError):
            return False
    raise ValueError(f"unknown operator {op!r}")


def matches(event, conditions):
    """All conditions must hold (AND). An 'any' key holds a list of
    alternative condition sets (OR)."""
    for key, expected in conditions.items():
        if key == "any":
            if not any(matches(event, alt) for alt in expected):
                return False
        elif not field_matches(event, key, expected):
            return False
    return True


def parse_time(event):
    raw = event.get("timestamp") or event.get("time") or event.get("@timestamp")
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return datetime.fromtimestamp(raw, tz=timezone.utc)
    s = str(raw).rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


class Rule:
    def __init__(self, spec, path=None):
        for required in ("id", "title", "severity", "match"):
            if required not in spec:
                raise ValueError(f"rule {path or spec.get('id')} missing {required!r}")
        self.spec = spec
        self.id = spec["id"]
        self.title = spec["title"]
        self.severity = spec["severity"].lower()
        self.mitre = spec.get("mitre", [])
        self.where = spec.get("where", {})
        self.match = spec["match"]
        self.preceded_by = spec.get("preceded_by")
        self.description = spec.get("description", "")
        # Correlation state: key tuple -> deque of timestamps of precursor events.
        self._history = defaultdict(deque)

    def _key(self, event):
        return tuple(str(get_field(event, f)) for f in self.preceded_by.get("same", []))

    def feed(self, event):
        """Return an alert dict if this event fires the rule, else None."""
        if self.where and not matches(event, self.where):
            return None

        is_match = matches(event, self.match)
        context = {}

        if self.preceded_by:
            pb = self.preceded_by
            ts = parse_time(event)
            if ts is None:
                return None
            window = pb.get("within_seconds", 600)
            key = self._key(event)
            q = self._history[key]
            while q and (ts - q[0]).total_seconds() > window:
                q.popleft()

            # Evaluate the match against history *before* recording this
            # event, so a rule whose precursor and match overlap (for
            # example "the fourth failure") still fires.
            if is_match:
                if len(q) >= pb.get("count", 1):
                    context["precursor_count"] = len(q)
                    context["precursor_first"] = q[0].isoformat()
                else:
                    is_match = False

            if matches(event, pb["match"]):
                q.append(ts)

        if not is_match:
            return None

        return {
            "rule": self.id,
            "title": self.title,
            "severity": self.severity,
            "mitre": self.mitre,
            "timestamp": event.get("timestamp"),
            "event": event,
            "context": context,
        }


def load_rules(path):
    rules = []
    files = [path] if os.path.isfile(path) else sorted(
        os.path.join(path, f) for f in os.listdir(path) if f.endswith(".json"))
    for f in files:
        with open(f) as fh:
            spec = json.load(fh)
        specs = spec if isinstance(spec, list) else [spec]
        for s in specs:
            rules.append(Rule(s, f))
    return rules


def load_events(path):
    with open(path) as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as e:
                print(f"skipping line {n}: {e}", file=sys.stderr)


def run(rules, events):
    alerts = []
    count = 0
    for ev in events:
        count += 1
        for r in rules:
            a = r.feed(ev)
            if a:
                alerts.append(a)
    return alerts, count


def print_alerts(alerts, n_events, n_rules):
    print(f"{n_events} events, {n_rules} rules, {len(alerts)} alerts\n")
    for a in sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["timestamp"] or "")):
        ev = a["event"]
        who = ev.get("user") or get_field(ev, "process.user") or ""
        host = ev.get("host", "")
        src = ev.get("src_ip", "")
        summary = " ".join(x for x in (host, who, src) if x)
        ctx = ""
        if a["context"]:
            ctx = "  (" + ", ".join(f"{k}={v}" for k, v in a["context"].items()) + ")"
        print(f"[{a['severity'].upper():<8}] {a['timestamp']}  {a['title']}")
        print(f"           rule={a['rule']}  {summary}{ctx}")
        if a["mitre"]:
            print(f"           mitre={','.join(a['mitre'])}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Run detection rules over JSONL events.")
    p.add_argument("--rules", required=True, help="rule file or directory")
    p.add_argument("--events", required=True, help="JSONL events file")
    p.add_argument("--json", action="store_true", help="emit alerts as JSON lines")
    p.add_argument("--min-severity", default="info", choices=list(SEVERITY_ORDER))
    args = p.parse_args(argv)

    rules = load_rules(args.rules)
    alerts, n = run(rules, load_events(args.events))
    cutoff = SEVERITY_ORDER[args.min_severity]
    alerts = [a for a in alerts if SEVERITY_ORDER.get(a["severity"], 9) <= cutoff]

    if args.json:
        for a in alerts:
            print(json.dumps(a))
    else:
        print_alerts(alerts, n, len(rules))
    return 0


if __name__ == "__main__":
    sys.exit(main())
