# Walkthrough
- [Walkthrough](#walkthrough)
  - [1. Before: What You Run](#1-before-what-you-run)
  - [2. Read](#2-read)
  - [3. Matched](#3-matched)
  - [4. One More Fact](#4-one-more-fact)
  - [5. Judged](#5-judged)
  - [6. Checked](#6-checked)
  - [7. The Alert](#7-the-alert)
  - [8. You Look](#8-you-look)
  - [9. Fixed](#9-fixed)
  - [10. Attacks Begin](#10-attacks-begin)

One exploit from announcement to fix, with a hub and scouts.

> [!WARNING]
> All of this is invented. nginx is real, but "QuicSand" isn't a real vulnerability. CVE-2099-10432 isn't a real CVE either. The output shows the plan: nothing is built yet.

![Timeline of the invented exploit, from the announcement at 02:10 to the fix at 08:15](images/walkthrough.svg)

**QuicSand**: a bug in nginx's HTTP/3 support lets anyone on the internet run code on the server. Announced at 02:10, with a public exploit at 02:40.

## 1. Before: What You Run
The scouts have already told the hub:

| System | What it is | Contains |
| --- | --- | --- |
| shop | online shop in a cluster, public | nginx 1.29.4 |
| wiki | internal wiki in the same cluster | nginx 1.28.0 |
| monitor | Debian server with the status page | nginx 1.26.3-3+deb13u4 |
| mailer | Node.js script that sends emails | no nginx |

## 2. Read
03:00, the hub's hourly run. Nine vulnerabilities are new, six of them serious. Claude reads those six in one call. For this one it's sent:
```
Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled. Fixed in 1.30.2.
```
Came back:
```json
{
  "product": "nginx",
  "names": ["nginx"],
  "only_if": "HTTP/3 (QUIC) is enabled",
  "checks": ["package_version", "setting", "listening_port"]
}
```

## 3. Matched
Code looks for `nginx` in what the scouts reported:
```
shop, wiki, monitor   have it
mailer                doesn't: dropped
```
- the other five match nothing you run

## 4. One More Fact
HTTP/3 matters, so the hub asks the scouts for nginx's `listen` lines:

| System | Answer |
| --- | --- |
| shop | `listen 443 quic reuseport;` |
| monitor | `listen 443 ssl;` |
| wiki | can't say: its settings are in a Secret, which scouts can't read |

## 5. Judged
One call for each system. Sent for the shop:
```
E1 advisory    Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled
E2 exploit     public since 02:40
E3 installed   nginx 1.29.4
E4 setting     listen 443 quic reuseport;
E5 Kubernetes  LoadBalancer shop: 443/TCP, 443/UDP, public
```
Came back:
```json
{
  "verdict": "affected",
  "reason": "nginx 1.29.4 is in the affected range. HTTP/3 is on and open to the internet.",
  "answers": [
    { "question": "present",        "answer": "yes", "evidence": "E3", "quote": "nginx 1.29.4" },
    { "question": "used",           "answer": "yes", "evidence": "E4", "quote": "listen 443 quic reuseport;" },
    { "question": "attacker_input", "answer": "yes", "evidence": "E1", "quote": "when HTTP/3 (QUIC) is enabled" },
    { "question": "exposed",        "answer": "yes", "evidence": "E5", "quote": "443/UDP, public" }
  ],
  "next_check": "none",
  "fix": "Upgrade to 1.30.2. Until then, remove the quic listen line and close UDP 443."
}
```

## 6. Checked
| System | Claude said | Code's check | Verdict |
| --- | --- | --- | --- |
| shop | affected | every quote found | **affected** |
| monitor | not affected: Debian's changelog says `deb13u4` has the fix | quote found, trusted source | **not affected** |
| wiki | not affected: a blog says few sites use HTTP/3 | a blog can't support "not affected" | **not sure** |

- comparing versions alone would have flagged `monitor`: Debian added the fix without changing nginx's version

## 7. The Alert
03:02, one Slack message:
```
🔴 QuicSand (CVE-2099-10432): nginx, public exploit
   affected   shop: HTTP/3 is on and open to the internet
   not sure   wiki: can't see if HTTP/3 is on

   Look closer:  smm explain CVE-2099-10432
```

## 8. You Look
07:30, on your laptop. You can read that Secret, though the scout can't:
```
$ smm explain CVE-2099-10432
QuicSand: attackers can take over nginx servers that have HTTP/3 on

✗  shop      affected       nginx 1.29.4 with HTTP/3 on. Upgrade to 1.30.2
✓  monitor   not affected   already has the fix
?  wiki      not sure       can't see if HTTP/3 is on

Check the wiki's nginx settings now? This only reads them. [Y/n] y

✓  wiki      not affected   HTTP/3 is off
```
- the answer goes to the hub, so it knows too. Only the `listen` line is sent

## 9. Fixed
08:15, the shop is rebuilt on nginx 1.30.2 and deployed. Its scout reports the new version:
```
$ smm explain CVE-2099-10432
✓  shop      not affected   fixed: nginx 1.30.2
✓  monitor   not affected   already has the fix
✓  wiki      not affected   HTTP/3 is off
```

## 10. Attacks Begin
Two days later CISA lists it as used in attacks. Nothing is at risk, so there's no alert. Had the shop not been fixed, you'd get a second one.

**In total**: five Claude calls (one to read, four to judge), one Slack message, 52 minutes from announcement to alert.
