# detection_engine

A small rule engine that runs detections over newline delimited JSON events. It is a scaled down version of what a SIEM does with Sigma rules: field matching with a handful of operators, plus time windowed correlation ("X after N occurrences of Y from the same source"). Standard library only; `detect.py` is about 250 lines and the rules are plain JSON.

I built it to understand what correlation actually costs and to have somewhere to write detections for the behaviours in the incident response case in this repo without needing a Splunk or Elastic instance.

## Run it

```
python3 make_events.py                                   # 433 seeded sample events
python3 detect.py --rules rules/ --events sample_events.jsonl
```

```
433 events, 6 rules, 6 alerts

[CRITICAL] 2026-12-14T03:19:48Z  Crontab modified with a reverse shell pattern
           rule=cron-reverse-shell  web-01 deploy
           mitre=T1053.003,T1059.004
[HIGH    ] 2026-12-14T03:16:43Z  SSH login success after repeated failures from the same source
           rule=ssh-success-after-failures  web-01 deploy 203.0.113.57  (precursor_count=17, precursor_first=2026-12-14T03:12:07+00:00)
           mitre=T1110.003,T1078.003
[HIGH    ] 2026-12-14T03:18:58Z  SSH authorized_keys file written
           rule=authorized-keys-modified  web-01 deploy
           mitre=T1098.004
[MEDIUM  ] 2026-12-14T03:22:08Z  Download tool writing into /tmp or /dev/shm
           rule=download-to-tmp  web-01 deploy
           mitre=T1105
[MEDIUM  ] 2026-12-14T03:24:58Z  Shell history cleared
           rule=shell-history-cleared  web-01 deploy
           mitre=T1070.003
[LOW     ] 2026-12-14T03:06:00Z  Repeated sudo failures by one user
           rule=sudo-failures-burst  bastion sysadmin  (precursor_count=3, ...)
           mitre=T1548.003
```

Five alerts on `web-01` in thirteen minutes, all attributed to `deploy`, severity climbing. The sixth is a sysadmin fat fingering their password on the bastion, which is what a low severity rule is for. The other 420 or so events are background noise and fire nothing.

`--json` emits one alert per line for piping somewhere else. `--min-severity high` filters.

## Rule format

```json
{
  "id": "ssh-success-after-failures",
  "title": "SSH login success after repeated failures from the same source",
  "severity": "high",
  "mitre": ["T1110.003", "T1078.003"],
  "where": {"event": "ssh_login"},
  "match": {"outcome": "success"},
  "preceded_by": {
    "match": {"outcome": "failure"},
    "same": ["src_ip"],
    "count": 5,
    "within_seconds": 600
  },
  "description": "..."
}
```

- `where` is a cheap pre-filter so most events are rejected before any real work.
- `match` is the condition that fires. Keys are field paths (dotted for nested objects) with an optional operator suffix: `|contains`, `|startswith`, `|endswith`, `|re`, `|gt`, `|lt`, `|exists`. A list value means "any of". An `any` key holds a list of alternative condition sets for OR.
- `preceded_by` adds correlation: the rule only fires if at least `count` events matching the inner `match`, sharing the same values for the `same` fields, occurred inside `within_seconds` before this one. State is a per key deque of timestamps that is trimmed as time moves forward, so memory stays bounded by the window, not the log size.

Rules in `rules/`:

| rule | severity | ATT&CK |
|---|---|---|
| ssh-success-after-failures | high | T1110.003, T1078.003 |
| authorized-keys-modified | high | T1098.004 |
| cron-reverse-shell | critical | T1053.003, T1059.004 |
| download-to-tmp | medium | T1105 |
| shell-history-cleared | medium | T1070.003 |
| sudo-failures-burst | low | T1548.003 |

## Things I got wrong the first time

The first version of the correlation code recorded a precursor event and then returned, without checking whether that same event was also a match. That is fine when precursor and match are different (failures then a success) and silently broken when they overlap ("the fourth failure"). The fix is to evaluate the match against existing history before appending the current event. The sudo rule exists partly as a regression test for this.

Timestamps are assumed to arrive in order. Out of order events would need a small reorder buffer, which real pipelines have and this one does not.

## Tests

```
python3 -m unittest tests.test_detection_engine
```
