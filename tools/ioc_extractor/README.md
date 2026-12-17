# ioc_extractor

Pulls indicators of compromise out of plain text and gives them back as a clean list, JSON, or CSV. It understands the defanging people use in reports (`hxxp://`, `[.]`, `(.)`, `[at]`) so you can paste a vendor advisory or a Slack thread straight in.

Types extracted: IPv4, IPv6, domains, URLs, email addresses, MD5, SHA1, SHA256, CVE IDs, MITRE ATT&CK technique IDs.

## Usage

```
python3 ioc_extractor.py report.txt
python3 ioc_extractor.py report.txt --json
python3 ioc_extractor.py report.txt --defang --csv > iocs.csv
cat notes.md | python3 ioc_extractor.py -
```

`--defang` re-neuters the output so it is safe to drop into a ticket or chat without creating clickable links. `--include-private` keeps RFC 1918 addresses, which are dropped by default because they are almost never useful as external indicators.

## Example

```
python3 ioc_extractor.py sample_report.txt --defang --csv
```

```
type,value
ipv4,203[.]0[.]113[.]57
url,hxxp://203[.]0[.]113[.]57:8000/x86_64[.]tar[.]gz
url,hxxps://login-cibc-verify[.]top/secure
email,billing[.]desk[at]protonmail-lookalike[.]example
domain,login-cibc-verify[.]top
sha256,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
cve,CVE-2024-6387
mitre_technique,T1110.003
...
```

## Design notes

- Hashes are matched longest first so a SHA256 is never also reported as an MD5 substring.
- The domain regex is restricted to a TLD list. Without that, every `file.docx` and `v1.2.3` in a document shows up as a domain. The list is easy to extend at the top of the file.
- Domains that are only present as part of an email address are not reported twice.
- Everything is standard library. No network calls are made.

## Tests

```
python3 -m unittest tests.test_ioc_extractor
```
