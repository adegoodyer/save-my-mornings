# Walkthrough
- [Walkthrough](#walkthrough)
  - [1. Before: What You Run](#1-before-what-you-run)
  - [2. Matched](#2-matched)
  - [3. Investigated](#3-investigated)
  - [4. One More Fact](#4-one-more-fact)
  - [5. Assessed](#5-assessed)
  - [6. Checked](#6-checked)
  - [7. The Alert](#7-the-alert)
  - [8. You Look](#8-you-look)
  - [9. Fixed](#9-fixed)
  - [10. Attacks Begin](#10-attacks-begin)

One vulnerability from publication to fix, with a server and collectors.

> [!WARNING]
> All of this is invented. nginx is real, but "QuicSand" isn't a real vulnerability. CVE-2099-10432 isn't a real CVE either. The output shows the plan: nothing is built yet.

![Timeline of the invented vulnerability, from publication at 02:10 to the fix at 08:15](images/walkthrough.svg)

**QuicSand**: a bug in nginx's HTTP/3 support lets anyone on the internet run code on the server. Published at 02:10.

## 1. Before: What You Run
The collectors have already told the server:

| System | What it is | Contains |
| --- | --- | --- |
| shop | online shop in a cluster, public | nginx 1.29.4 |
| wiki | internal wiki in the same cluster | nginx 1.28.0 |
| monitor | Debian machine with the status page | nginx 1.26.3-3+deb13u4 |
| mailer | Node.js script that sends emails | no nginx |

Claude has already given each package the names a CVE might use. For nginx: `nginx`, `f5`, `nginx open source`.

## 2. Matched
03:00, the server's hourly run. Code only:
```
34 new CVEs since 02:00
   33 name nothing you run
    1 kept: CVE-2099-10432 (nginx), on shop, wiki and monitor
```

## 3. Investigated
The server asks the investigator for CVE-2099-10432, without saying why. It comes back with a case file:

| | What it found | Source | Trust |
| --- | --- | --- | --- |
| affected | 1.25.0 to 1.30.1 | CVE record, 02:10 | vendor |
| only if | HTTP/3 (QUIC) is enabled | nginx's advisory, 02:05 | vendor |
| fixed | 1.30.2 | nginx's advisory, 02:05 | vendor |
| fixed | 1.26.3-3+deb13u4 | Debian's changelog, 02:31 | distribution |
| workaround | remove the `quic` listen line | nginx's advisory, 02:05 | vendor |
| exploit | **claimed** | one new GitHub repo, 02:40 | unofficial |
| use | few sites turn HTTP/3 on | a blog, 2098 | unofficial |

## 4. One More Fact
HTTP/3 matters, so the server asks the collectors for nginx's `listen` lines:

| System | Answer |
| --- | --- |
| shop | `listen 443 quic reuseport;` |
| monitor | `listen 443 ssl;` |
| wiki | can't say: its settings are in a Secret, which collectors can't read |

## 5. Assessed
One call for each system. Sent for the shop:
```
E1 vendor      Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled
E2 exploit     claimed: one GitHub repo since 02:40
E3 installed   nginx 1.29.4
E4 setting     listen 443 quic reuseport;
E5 Kubernetes  LoadBalancer shop: 443/TCP, 443/UDP, public
```
Came back:
```json
{
  "verdict": "affected",
  "reason": "nginx 1.29.4 is in the affected range. HTTP/3 is on and open to the internet.",
  "attacker_gains": "control",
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
03:02. The shop is **urgent**: attackers can reach it and would gain control. That's enough, even though the exploit is only a claim. One Slack message:
```
🔴 Urgent: QuicSand (CVE-2099-10432), nginx
   affected   shop: HTTP/3 is on and open to the internet
   not sure   wiki: can't see if HTTP/3 is on
   exploit    claimed, not confirmed

   Look closer:  smm explain CVE-2099-10432
```

## 8. You Look
07:30, on your laptop. You can read that Secret, though the collector can't:
```
$ smm explain CVE-2099-10432
CVE-2099-10432: QuicSand
Published 2099-03-04. Exploit claimed

✗  shop  affected, urgent
   nginx 1.29.4 with HTTP/3 on.
   Fix: upgrade to 1.30.2.
?  wiki  not sure
   Can't see if HTTP/3 is on.
✓  monitor  not affected
   Debian fixed this in 1.26.3-3+deb13u4, which is installed.

Check nginx's listen setting on wiki now? This only reads it. [Y/n] y

✓  wiki  not affected
   HTTP/3 is off.
```
- the answer goes to the server, so it knows too. Only the `listen` line is sent

## 9. Fixed
08:15, the shop is rebuilt on nginx 1.30.2 and deployed. Its collector reports the new version:
```
$ smm explain CVE-2099-10432
✓  shop  not affected
   nginx 1.30.2 has the fix.
✓  monitor  not affected
   Debian fixed this in 1.26.3-3+deb13u4, which is installed.
✓  wiki  not affected
   HTTP/3 is off.
```

## 10. Attacks Begin
Two days later CISA lists it as used in attacks, so the exploit is now **confirmed**. Nothing is at risk, so there's no alert. Had the shop not been fixed, you'd get a second one.

**In total**: five Claude calls (one to investigate, four to assess), one Slack message, 52 minutes from publication to alert.
