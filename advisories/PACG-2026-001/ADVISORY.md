# PACG-2026-001: Path traversal in fileserve.py allows reading arbitrary files

| field | value |
|---|---|
| Advisory ID | PACG-2026-001 (internal numbering; this is not a CVE) |
| Affected | `fileserve.py`, all versions before the fix in `fix.patch` |
| Component | `/download` endpoint, `file` query parameter |
| Weakness | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| CVSS 3.1 | 7.5 High, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Discovered | 2026-12-16 |
| Reporter | Jesse Palmer |
| Status | Fixed |

## Scope note

`fileserve.py` is a small file download service I wrote for this repository so that the full disclosure cycle (find, prove, score, fix, verify, write up) could be shown end to end on code that is safe to publish. It is not a third party product and this advisory is not a CVE. The vulnerability class, the proof of concept technique, the scoring and the fix are all real and apply directly to the same bug in production code, which is one of the most common findings in web application assessments.

## Description

The `/download` endpoint takes a `file` parameter and joins it onto the service's public directory with `os.path.join()`. No check is made that the resulting path is still inside that directory. A request containing `..` segments, or an absolute path, causes the server to open and return any file the service process can read.

Vulnerable code (`vulnerable_app/fileserve.py`, line 33):

```python
path = os.path.join(PUBLIC, name)
```

Two things make it worse than it looks. `os.path.join` discards everything before an absolute component, so `file=/etc/passwd` resolves to `/etc/passwd` directly, no `..` needed. And the server reads the file into memory in full before responding, so a large file can also exhaust memory, though that is a secondary concern.

## Proof of concept

`poc.py` starts the service on a random localhost port and sends four payloads:

```
$ python3 poc.py vulnerable_app/fileserve.py
control request for report.txt: 200 OK
  ../secret.conf         -> 200  'db_password=not-a-real-secret'
  ..%2fsecret.conf       -> 200  'db_password=not-a-real-secret'
  %2e%2e/secret.conf     -> 200  'db_password=not-a-real-secret'
  /etc/hostname          -> 200  'vm'

result: VULNERABLE, file outside public/ was served
```

Manually, the same thing is one `curl`:

```
curl 'http://127.0.0.1:8080/download?file=../secret.conf'
```

## Impact

An unauthenticated remote attacker can read any file readable by the account running the service: configuration files with credentials, source code, SSH private keys if the service runs as a user that has them, `/etc/passwd`, and so on. There is no write primitive, so integrity and availability are not directly affected, which is reflected in the CVSS vector (C:H / I:N / A:N).

## Fix

Resolve the joined path to its real, absolute form and reject it if it does not start with the public directory. `realpath()` collapses `..`, duplicate slashes and symlinks, so a symlink inside `public/` that points outside is caught as well.

```python
path = os.path.realpath(os.path.join(PUBLIC, name))
if os.path.commonpath([path, PUBLIC]) != PUBLIC:
    self.send_error(403, "invalid file name")
    return
```

`os.path.commonpath` is used instead of `startswith` on purpose: `startswith("/srv/public")` would also accept `/srv/public_old/secret`.

The complete change is in `fix.patch`; the patched service is in `fixed_app/`.

## Verification

```
$ python3 poc.py fixed_app/fileserve.py
control request for report.txt: 200 OK
  ../secret.conf         -> 403
  ..%2fsecret.conf       -> 403
  %2e%2e/secret.conf     -> 403
  /etc/hostname          -> 403

result: not vulnerable
```

The legitimate request still works; every traversal attempt is refused. `tests/test_advisory.py` runs this automatically.

## Detection

For anyone hunting this in logs: look for `%2e%2e`, `..%2f`, `../` or an absolute path in the `file` parameter of `/download` requests. The vulnerable server logs every request to stderr, so the evidence is there.

## Timeline

| date | event |
|---|---|
| 2026-12-16 | Issue found during code review of the sample service |
| 2026-12-16 | Proof of concept written and confirmed |
| 2026-12-16 | Fix written, PoC re-run against the fix |
| 2026-12-17 | Advisory published with this repository |

## Disclosure policy

For anything I find in software I do not own, I follow coordinated disclosure: private report to the vendor or maintainer, 90 days (or sooner if a fix ships) before any public detail, and no public proof of concept until a fix is available. The policy is written out in `../DISCLOSURE_POLICY.md`.
