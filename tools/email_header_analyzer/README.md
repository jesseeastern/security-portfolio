# email_header_analyzer

Reads a raw `.eml` file and answers the questions a SOC analyst asks about a reported phishing email, in one pass:

- Who actually sent this? (Return-Path and the first public hop in the Received chain, not the From line)
- Did SPF, DKIM and DMARC pass?
- Do From, Reply-To and Return-Path agree with each other?
- Is the display name pretending to be a different address?
- Where do the links really go, and does the visible text lie about it?

Standard library only, so it runs anywhere Python 3 does.

## Usage

```
python3 header_analyzer.py message.eml
python3 header_analyzer.py message.eml --json
```

To get an `.eml` out of Outlook or Gmail, use "Download message" or "Show original" and save the result.

## Example

```
python3 header_analyzer.py samples/phish_invoice.eml
```

```
Origin IP:    203.0.113.88
Auth:         SPF=fail  DKIM=none  DMARC=fail

Links
  "https://www.cibc.com/business/invoices" -> http://203.0.113.88/secure/login
  "View invoice" -> http://cibc.com@203.0.113.88/secure/login

Verdict: LIKELY PHISHING  (9 findings)
  - Reply-To domain (protonmail-lookalike.example) differs from From domain (example-sender.net)
  - display name contains an address (alerts@cibc.com) that does not match the real sender
  - SPF result is fail
  - DMARC result is fail
  - link text shows www.cibc.com but target is 203.0.113.88
  - link host contains '@' (userinfo trick): cibc.com@203.0.113.88
  ...
```

The second sample, `samples/legit_newsletter.eml`, comes back clean. Both samples are fabricated and use documentation IP ranges.

## Checks performed

| check | why it matters |
|---|---|
| Received chain, oldest first | the From header is free text; the Received chain is written by the mail servers |
| first public IP in the chain | this is what you pivot on for threat intel and blocking |
| SPF / DKIM / DMARC from Authentication-Results | a fail or missing result on a message that claims to be from a bank is the single strongest signal |
| Reply-To and Return-Path vs From | attackers often spoof From but need replies and bounces to reach them |
| address embedded in the display name | the classic "Name <real@bank.com>" <attacker@other.com> trick |
| link text vs link target | the visible URL and the href are different strings |
| bare IP or `user@host` in a link | both are rare in legitimate mail |

## Scoring

The verdict is deliberately simple: zero findings is clean, one or two is suspicious, three or more is likely phishing. The findings list is the useful part; the verdict is just a sort key for a queue.

## Limits

- Only the first Authentication-Results header is trusted. On a real mail gateway you would check that it was written by your own MX and not injected upstream.
- No DNS lookups are performed, so SPF and DKIM are read from the header, not recomputed.
- IPv6 hops are not parsed yet.
