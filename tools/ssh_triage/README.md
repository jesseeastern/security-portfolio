# ssh_triage

A small log triage script for the first ten minutes of an SSH brute force investigation. Point it at `auth.log` or `/var/log/secure` and it tells you which IPs are hammering the box, which usernames they are guessing, and, most importantly, whether any of those IPs eventually got in.

I wrote this because every time I looked at a noisy auth log I ended up re-typing the same grep and awk pipeline. This does the same job and also catches the pattern that grep alone misses: a burst of failures followed by an `Accepted` line from the same source.

## Usage

```
python3 ssh_triage.py /var/log/auth.log
python3 ssh_triage.py auth.log --threshold 10 --window 300
python3 ssh_triage.py auth.log --json > triage.json
cat auth.log | python3 ssh_triage.py -
```

Options:

| flag | default | meaning |
|---|---|---|
| `--threshold` | 5 | failures inside the window before an IP is flagged |
| `--window` | 600 | sliding window size in seconds |
| `--year` | current year | syslog lines have no year, so you can set one |
| `--json` | off | machine readable output |

## Example

Run against the sample log in this folder:

```
python3 ssh_triage.py sample_auth.log --threshold 5 --window 300
```

Output:

```
SSH TRIAGE REPORT
============================================================
Events parsed:        68
Failed attempts:      33
Invalid user probes:  30
Accepted logins:      5
Unique failing IPs:   2
Brute force sources:  1

!! SUCCESSFUL LOGIN AFTER REPEATED FAILURES (investigate first)
   2026-12-14T03:18:24  203.0.113.57     user=deploy       method=password   failures before=27
   2026-12-14T03:45:08  203.0.113.57     user=deploy       method=publickey  failures before=27

Brute force sources
   IP                fails  users  window
   203.0.113.57         27     12  2026-12-14T03:12:07 to 2026-12-14T03:17:54
...
```

## How the detection works

Failures are grouped per source IP and sorted by time. A sliding window walks the list and the IP is flagged the moment `threshold` events fit inside `window` seconds. This is cheap (linear in the number of events) and does not need the whole log in memory beyond the parsed events.

A separate pass looks at every `Accepted` line. If the source IP was flagged, or had at least three failures before that success, it goes into the "investigate first" section at the top of the report.

## Limits

- Only the classic syslog format is parsed. Journald output should be exported with `journalctl -u ssh -o short` first.
- IPv6 sources are not matched by the regex yet.
- It does not do any enrichment (GeoIP, ASN, threat intel). Pair it with `ioc_extractor` and your own lookups.

## Tests

```
python3 -m unittest tests.test_ssh_triage
```
