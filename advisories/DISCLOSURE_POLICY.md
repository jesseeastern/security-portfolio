# Disclosure policy

How I handle vulnerabilities I find in software I do not own.

1. **Report privately first.** To the project's security contact, `SECURITY.md`, bug bounty program, or a maintainer's listed email, in that order of preference. If none exist, to the CERT coordination centre for the vendor's country (CCCS in Canada, CERT/CC in the US).
2. **Give a clear report.** Affected version, steps to reproduce, impact, and a suggested fix if I have one. The same structure as the advisories in this folder.
3. **90 day window.** I will not publish details or proof of concept code for 90 days after the first report, or until a fix is released, whichever is sooner. If the vendor asks for more time and is making progress, I will extend it.
4. **No exploitation beyond proof.** Testing stops at the minimum needed to demonstrate the issue. No data exfiltration, no persistence, no touching other users' data, no testing against systems I do not have permission to test.
5. **Credit is nice, not required.** I will ask to be credited; I will not withhold a report over it.
6. **Advisory numbering.** Internal IDs are `PACG-YYYY-NNN`. They are not CVEs. If a CVE is assigned, it is listed alongside.

## Advisories in this folder

| id | title | status |
|---|---|---|
| [PACG-2026-001](PACG-2026-001/ADVISORY.md) | Path traversal in fileserve.py (sample service written for this repo) | fixed |

Reports against third party software will be added here only after the disclosure window above has passed.
