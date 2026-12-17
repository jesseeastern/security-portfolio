# 02: Hidden exfil in a DNS log

**Category:** forensics / network
**Files:** `dns.log` (900 lines of resolver logs), `solve.py`, `make_challenge.py`

## The challenge

A DNS resolver log covering about 40 minutes for a small office subnet. The brief: "something left the building, find out what and from where."

```
2026-12-15T09:14:05Z 10.20.1.15 query A www.reddit.com NOERROR
2026-12-15T09:14:06Z 10.20.1.11 query AAAA slack.com NOERROR
...
```

## Solving it

Reading 900 lines by eye is a waste of time, so the first step is to summarise per registered domain: how many queries, how long are the subdomain labels on average, how random do they look (Shannon entropy), and what fraction are unique. Legitimate domains get queried over and over with the same short names. Exfil looks like the opposite.

```
domain                       queries avg sub len avg entropy unique
cdn-metrics-sync.xyz               5        40.0        4.23   1.00
googleapis.com                    45        12.0        3.42   0.02
office365.com                     48         7.0        2.13   0.02
```

One domain stands out on every column at once: long labels, high entropy, every query unique, and it is a `.xyz` nobody recognises. All five queries came from `10.20.1.22`, and they were TXT queries, which is itself unusual for a workstation.

Pulling those five names out:

```
000.mn2xg5dpnvsxeidfpbyg64tufqqgi3zanzxxiidtnbqxezjlmfrwg5bmmjqwyylonzxw.cdn-metrics-sync.xyz
001.ymjqgaytfqqgiobsgaxdcmjlgeydanzmgmytasbqgaxdambrgaydglrzhezdcmbogq2qu.cdn-metrics-sync.xyz
...
```

The first label is a sequence number, the second is the payload. Sort by sequence, join the payloads, and try the usual encodings. Lowercase A to Z plus 2 to 7 is base32 with the padding stripped (which is common in DNS exfil because `=` is not a valid hostname character).

```
decoded as base32:

customer export, do not share
acct,balance
1001,4820.11
...
FLAG{dns_is_a_covert_channel}
```

## Detection notes

What would have caught this in production, in rough order of effort:

1. Alert on TXT queries from workstations. Almost nothing on a user's laptop legitimately does this.
2. Alert on label length. Anything with a single label over 30 to 40 characters deserves a look.
3. Alert on newly seen registered domains with high entropy subdomains over a short window. This is what the solver computes; a SIEM can do the same with a per-domain aggregate.
4. Block outbound DNS to anything except the corporate resolver, so at least the resolver sees everything.

The thing that does not work is looking at query volume alone. Five queries is nothing, and the data still left.
