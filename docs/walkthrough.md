# Walkthrough
- [Walkthrough](#walkthrough)
  - [1. Before: What You Run](#1-before-what-you-run)
  - [2. Found](#2-found)
  - [3. The Advisory](#3-the-advisory)
  - [4. Judged](#4-judged)
  - [5. Checked](#5-checked)
  - [6. The Alert](#6-the-alert)
  - [7. Settled](#7-settled)
  - [8. Fixed](#8-fixed)
  - [9. Attacks Begin](#9-attacks-begin)

One exploit from announcement to fix.

> [!WARNING]
> All of this is invented. nginx is real, but "QuicSand" isn't a real vulnerability, and CVE-2099-10432 isn't a real CVE. The output shows the plan: `smm` isn't built yet.

![Timeline: announced at 02:10, found at 03:00, judged, checked and one Slack message by 03:02, settled at 07:30, fixed at 08:15, and no alert when attacks begin two days later](images/walkthrough.svg)

**QuicSand**: a bug in nginx's HTTP/3 support lets anyone on the internet run code on the server. Announced at 02:10.

## 1. Before: What You Run
From last night's `smm scan`:

| Target | What it is | Contains |
| --- | --- | --- |
| `acme/shop-web:5.1` | online shop, public | nginx 1.29.4 |
| `acme/wiki:2.0` | internal wiki | nginx 1.28.0 |
| `monitor` | Debian server with the status page | nginx 1.26.3-3+deb13u4 |
| `~/code/mailer` | Node.js script that sends emails | no nginx |

## 2. Found
03:00, `smm watch`. Code only:
```
9 new or changed CVEs since 02:00
  8 dropped: you don't run the product
  1 kept:    CVE-2099-10432 (nginx), public exploit found
```
- `mailer` is ruled out here too: it has no nginx

## 3. The Advisory
Claude reads it once, for every target.

Sent:
```
Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled. Fixed in 1.30.2.
```
Came back:
```json
{
  "product": "nginx",
  "affected": "1.25.0 to 1.30.1",
  "fixed": "1.30.2",
  "only_if": "HTTP/3 (QUIC) is enabled",
  "check": ["package version", "a 'listen ... quic' line in the config", "UDP 443 open"]
}
```

## 4. Judged
One call for each target. Sent for the shop:
```
E1 advisory    Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled
E2 exploit     public since 02:40
E3 installed   nginx 1.29.4
E4 nginx.conf  listen 443 quic reuseport;
E5 Kubernetes  LoadBalancer shop-web: 443/TCP, 443/UDP, public
```
Came back:
```json
{
  "verdict": "affected",
  "reason": "nginx 1.29.4 is in the affected range, HTTP/3 is on and UDP 443 is public.",
  "checks": [
    { "question": "present",        "answer": "yes", "evidence": "E3", "quote": "nginx 1.29.4" },
    { "question": "used",           "answer": "yes", "evidence": "E4", "quote": "listen 443 quic reuseport;" },
    { "question": "attacker_input", "answer": "yes", "evidence": "E1", "quote": "when HTTP/3 (QUIC) is enabled" },
    { "question": "exposed",        "answer": "yes", "evidence": "E5", "quote": "443/UDP, public" }
  ],
  "fix": "Upgrade to 1.30.2. Until then, remove the quic listen line and close UDP 443."
}
```

## 5. Checked
| Target | Claude said | Code's check | Verdict |
| --- | --- | --- | --- |
| shop | affected | every quote found | **affected** |
| monitor | not affected: Debian's changelog says `deb13u4` has the fix | quote found, trusted source | **not affected** |
| wiki | not affected: a blog says most sites don't enable HTTP/3 | a blog can't support "not affected" | **unknown** |

- comparing versions alone would have flagged `monitor`: Debian added the fix without changing nginx's version

## 6. The Alert
03:02, one Slack message:
```
🔴 QuicSand (CVE-2099-10432): nginx, public exploit
   affected   acme/shop-web:5.1
   unknown    acme/wiki:2.0
   Details: smm explain CVE-2099-10432
```

## 7. Settled
07:30, in Claude Code with the skill:

> **You:** How bad is QuicSand for us?
>
> **Claude:** Your shop is exposed to the internet, so fix that first. Turning off HTTP/3 protects it straight away; browsers fall back to HTTP/2. For the wiki I need to see its nginx config. May I run this read-only command?
> `kubectl --context homelab -n wiki get configmap wiki-nginx -o yaml`
>
> **You:** Yes

The config only has `listen 8080;`, so HTTP/3 is off. The skill passes the output to `smm`, which judges the wiki again:
```
$ smm settle CVE-2099-10432 acme/wiki:2.0 < wiki-nginx.yaml
✓  acme/wiki:2.0   not affected   HTTP/3 is off
```
- works the same without the skill: run the command yourself and pipe in the output

## 8. Fixed
08:15, the shop is rebuilt on nginx 1.30.2 and deployed:
```
$ smm verify CVE-2099-10432
✓  acme/shop-web:5.2   fixed          nginx 1.30.2
✓  acme/wiki:2.0       not affected   HTTP/3 is off
✓  monitor             not affected   fixed in 1.26.3-3+deb13u4
```

## 9. Attacks Begin
Two days later CISA lists the CVE as exploited. `smm` looks again, finds nothing at risk and stays quiet. An unfixed shop would have meant a second alert.

**In total**: five Claude calls, one Slack message, 52 minutes from announcement to alert.
