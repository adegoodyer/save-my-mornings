# Walkthrough
- [Walkthrough](#walkthrough)
  - [The Example](#the-example)
  - [The Parts of smm](#the-parts-of-smm)
  - [Timeline](#timeline)
  - [1. Finding a Match](#1-finding-a-match)
  - [2. Building a Case File](#2-building-a-case-file)
  - [3. Ruling Out the Status Page](#3-ruling-out-the-status-page)
  - [4. Checking Whether HTTP/3 Is Enabled](#4-checking-whether-http3-is-enabled)
  - [5. Assessing the Shop](#5-assessing-the-shop)
  - [6. Assessing the Wiki](#6-assessing-the-wiki)
  - [7. Sending the Alert](#7-sending-the-alert)
  - [8. Checking the Wiki Manually](#8-checking-the-wiki-manually)
  - [9. Upgrading the Shop](#9-upgrading-the-shop)
  - [10. When Attacks Begin](#10-when-attacks-begin)
  - [Where to Go Next](#where-to-go-next)

`smm` tells you which of your systems are affected when a new software vulnerability is published. This walkthrough follows a single vulnerability from the moment it becomes public until it's fixed, explaining what `smm` does at each step and why it works that way. It's written for anyone who wants to understand how `smm` reaches its answers and you don't need to have read the other documents first.

> [!NOTE]
> nginx is real software but the QuicSand vulnerability, its CVE number and the four systems were made up for this example.
>
> The walkthrough shows the complete design, which is only partly built. You can already run `smm explain` from your own machine but the server, the collectors and the Slack alerts are still to come. So is reading a setting from inside a Kubernetes cluster, which happens in step 8. The [roadmap](04-roadmap.md) shows what's finished.

## The Example
Imagine you look after four systems for a small company. Three of them use a popular web server called nginx and each one runs a different version:

| System | What it is | Who can reach it | nginx version |
| --- | --- | --- | --- |
| **shop** | an online shop running in a Kubernetes cluster | anyone on the internet | 1.29.4 |
| **wiki** | the staff wiki, running in the same cluster | staff only | 1.28.0 |
| **monitor** | a Debian server that hosts a status page | staff only | 1.26.3-3+deb13u4 |
| **mailer** | a Node.js script that sends emails | nobody | not installed |

The version on `monitor` looks different because it comes from Debian. Linux distributions often add a security fix to the version they already ship instead of moving to a newer one, so the ending `deb13u4` says more about which fixes it has than the `1.26.3` at the start.

At 02:10 one morning, a vulnerability is published in nginx's support for HTTP/3, the newest version of the protocol that browsers use to load websites. An attacker can send a specially made request and run their own code on the server, which gives them control of it. Researchers call it QuicSand because HTTP/3 is built on a network protocol called QUIC. It's also given the identifier CVE-2099-10432. Every published vulnerability gets a CVE number like this so that everyone can be sure they're talking about the same one.

nginx is only vulnerable when HTTP/3 has been enabled and it's off by default. This means a system can run an affected version without being at risk, so comparing version numbers isn't enough to tell you which of the four need fixing.

## The Parts of smm
`smm` splits the work between several parts, which you'll see throughout the example:

| Part | What it does |
| --- | --- |
| **Collectors** | run on or alongside your systems and report what's installed, how it's set up and who can reach it |
| **Server** | receives those reports, looks for new vulnerabilities and sends the alerts |
| **Investigator** | researches a vulnerability using public sources and writes up what it finds as a case file |
| **Assessor** | compares a case file with one of your systems and decides whether that system is affected |
| **CLI** | the `smm` command, which you use to see the results or check something yourself |

The investigator and the assessor both use Claude, Anthropic's AI model, but they're kept apart for safety. The investigator reads web pages that anyone could have written, so it's never told what you run. The assessor does see details of your systems but only one at a time, with no internet access and no tools. If a malicious page tried to trick Claude, there would be nothing useful for it to reach.

Claude is only used where judgement is needed. Everything that can be done reliably in ordinary code is done that way, including checking Claude's answers.

## Timeline
This timeline shows the whole example, with the colours showing who or what carried out each step. The sections after it go through the steps in the same order.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/walkthrough-dark.svg">
  <img alt="Timeline of the example. Overnight, between 02:10 and 03:02, the vulnerability is published, matched, researched, assessed and an alert is sent. Later that morning the wiki is checked at 07:30 and the shop is upgraded at 08:15. Two days later attacks begin, but nothing is affected any more" src="images/walkthrough-light.svg">
</picture>

The alert goes out 52 minutes after the vulnerability is published, without anyone having to be awake. Most of that time is spent waiting for the next hourly run and the work itself takes about two minutes.

## 1. Finding a Match
The collectors have already told the server which software each system has installed. Once an hour, the server downloads the CVEs published since its last run and looks for any that name something on that list. At 03:00 it finds one:

```
34 new CVEs since 02:00
   33 name nothing you run
    1 kept: CVE-2099-10432 (nginx), on shop, wiki and monitor
```

The other 33 CVEs are about software that none of the four systems use, so they go no further. The mailer isn't listed because it doesn't have nginx.

This step is ordinary code because it only compares names. It deliberately ignores how severe each CVE is rated, because about one in five of the vulnerabilities that attackers went on to use [weren't rated high](measurements.md#ratings) when they were published.

## 2. Building a Case File
The server now asks the investigator to research CVE-2099-10432. It sends the CVE number and nothing else, so the investigator doesn't know which systems are involved or even why it's being asked.

The investigator reads the official CVE record, nginx's own security advisory, the records kept by Linux distributions and any other public pages it can find. The result is a case file, where every finding has a source and a level of trust:

| Finding | Source | Trust |
| --- | --- | --- |
| versions 1.25.0 to 1.30.1 are affected | the CVE record | vendor |
| only servers with HTTP/3 enabled are vulnerable | nginx's advisory | vendor |
| nginx 1.30.2 has the fix | nginx's advisory | vendor |
| Debian's package has the fix from version 1.26.3-3+deb13u4 | Debian's changelog | distribution |
| removing the `quic` setting protects a server until it's upgraded | nginx's advisory | vendor |
| somebody claims to have a working exploit | a new GitHub repository | unofficial |
| few websites have HTTP/3 enabled | an old blog post | unofficial |

The trust level depends on who published the information. "Vendor" means the people who make the software and "distribution" means the Linux distribution that packages it. Only those two can be used as proof that a system is safe, because anyone can write a blog post or create a GitHub repository.

An exploit is a working method of attacking the vulnerability. The only sign of one so far is a single unofficial repository, so the case file records it as **claimed**. It would become **likely** if a second independent source agreed and **confirmed** if a trusted organisation reported real attacks.

## 3. Ruling Out the Status Page
Before involving Claude again, the server checks whether the case file already answers the question for any of the systems. It does for `monitor`, where Debian's changelog says the fix is in version 1.26.3-3+deb13u4 and that's exactly the version installed. The verdict is **not affected**.

A tool that only compared version numbers would have got this wrong. nginx 1.26.3 falls inside the affected range of 1.25.0 to 1.30.1, so `monitor` would have been reported as vulnerable even though Debian had already fixed it.

## 4. Checking Whether HTTP/3 Is Enabled
The other two systems both run affected versions, so the answer depends on whether HTTP/3 is enabled. That isn't something the collectors normally report, so the server asks the cluster's collector for one more detail.

nginx controls this with its `listen` setting, which says which port and protocol to accept connections on. HTTP/3 is enabled when that line includes the word `quic`. These are the collector's answers:

| System | Answer | What it means |
| --- | --- | --- |
| shop | `listen 443 quic reuseport;` | HTTP/3 is enabled |
| wiki | not allowed to read it | unknown |

The wiki keeps its nginx configuration in a Kubernetes Secret, which is the place a cluster stores passwords and other sensitive values. Collectors are never given permission to read Secrets, so this one can't answer.

The server can only ask for things on a fixed list of read-only checks that's built into every collector. Even if somebody broke into the server, they couldn't use the collectors to run commands on your systems.

## 5. Assessing the Shop
The assessor now gets everything that's relevant to the shop. Each piece of evidence has a number so that Claude can refer to it:

```
E1 vendor      Affects nginx 1.25.0 to 1.30.1 when HTTP/3 (QUIC) is enabled
E2 exploit     claimed: one GitHub repo since 02:40
E3 installed   nginx 1.29.4
E4 setting     listen 443 quic reuseport;
E5 Kubernetes  LoadBalancer shop: 443/TCP, 443/UDP, public
```

The last line comes from the cluster. It says that the shop accepts connections from the internet on port 443, including over UDP, which is what HTTP/3 uses.

Claude has to answer the same four questions about every system. Each answer needs a quote from the evidence to support it:

| Question | Answer | Supporting quote |
| --- | --- | --- |
| Is the vulnerable software installed? | yes | E3: `nginx 1.29.4` |
| Is the vulnerable part being used? | yes | E4: `listen 443 quic reuseport;` |
| Can an attacker send it data? | yes | E1: `when HTTP/3 (QUIC) is enabled` |
| Can an attacker connect to it? | yes | E5: `443/UDP, public` |

Claude concludes that the shop is **affected** and that an attacker would gain control of it. It recommends upgrading to nginx 1.30.2 and removing the `quic` setting if the upgrade has to wait.

The answer isn't accepted straight away. Code first checks that every quote appears word for word in the evidence it came from, which would catch Claude making something up. All four quotes are there, so the verdict stands.

## 6. Assessing the Wiki
The wiki goes through the same process but without knowing whether HTTP/3 is enabled. Claude suggests that it's **not affected** and quotes the blog post that says few websites use HTTP/3.

This time the check fails. The quote is real but it comes from an unofficial source, which can't be used to say that a system is safe. Whether other websites use HTTP/3 doesn't tell you anything about this one either. The verdict is changed to **inconclusive**, with a note that the `listen` setting would settle it.

`smm` is strict about this because telling you that a vulnerable system is safe is the worst mistake it could make. When there isn't enough evidence it says so.

An unknown setting doesn't always end this way. Claude often answers **affected** instead, because the version is affected and nothing shows that HTTP/3 is off. That's just as safe, but `smm` doesn't offer to check the setting for you then. The reason says that it isn't known and you'd look it up yourself. [Step 3.7 of the roadmap](04-roadmap.md#phase-3---cluster-collectors) is to make the offer in both cases.

In this example, the four systems end up with these verdicts:

| System | Verdict | Reason |
| --- | --- | --- |
| shop | **affected** | it runs an affected version with HTTP/3 enabled and anyone can reach it |
| wiki | **inconclusive** | it runs an affected version but nobody knows yet whether HTTP/3 is enabled |
| monitor | **not affected** | Debian's fix is installed |
| mailer | not assessed | it doesn't have nginx |

## 7. Sending the Alert
The server decides how urgent each result is from what an attacker would gain and how easily they could reach the system. The shop is **urgent** because it's open to the internet and an attacker would gain control of it. Urgent alerts are sent immediately, even at night, so this message arrives in Slack at 03:02:

```
🔴 Urgent: QuicSand (CVE-2099-10432), nginx
   affected       shop: HTTP/3 is on and open to the internet
   inconclusive   wiki: can't see if HTTP/3 is on
   exploit        claimed, not confirmed

   Look closer:  smm explain CVE-2099-10432
```

There's one message for the vulnerability instead of one for each system. The last line is the command to run for more detail.

The alert doesn't wait for the exploit to be confirmed. About half of the exploited vulnerabilities that the project [measured](measurements.md#signs-of-an-exploit) showed no public sign of it on the first day, so waiting for proof would often mean hearing about it too late.

## 8. Checking the Wiki Manually
At 07:30 you see the alert and run the command it suggests. The CLI is connected to the server, so it shows the results from overnight:

```
$ smm explain CVE-2099-10432
CVE-2099-10432: QuicSand
Published 2099-03-04. Exploit claimed

✗  shop  affected, urgent
   nginx 1.29.4 is in the affected range. HTTP/3 is on and open to the internet.
   Fix: Upgrade to 1.30.2. Until then, remove the quic listen line and close UDP 443.
?  wiki  inconclusive
   nginx 1.28.0 is in the affected range but there's no evidence of whether HTTP/3 is on.
   To settle it: look at the setting nginx listen
✓  monitor  not affected
   Debian fixed this in nginx 1.26.3-3+deb13u4 and 1.26.3-3+deb13u4 is installed.
✓  mailer  not installed

Checked 4 of 4 systems

Check nginx's listen setting on wiki now? It only reads it from the ConfigMaps and Secrets that hold it, with your own access to the cluster. [Y/n] y

wiki, from secret wiki-conf:
   nginx's settings have: listen 443 ssl. That's from the files that the cluster mounts, which are all there is in /etc/nginx/conf.d. Files that are built into the image and options that it's started with weren't read

Send that to https://smm.example.com, which shows it to Claude? Nothing else that was read is sent. [Y/n] y

✓  wiki  not affected
   nginx 1.28.0 is in the affected range but HTTP/3 is off, which the fault needs.
```

The collector wasn't allowed to read the wiki's configuration but your own account is, so the CLI offers to check the setting using your access. You answer `y` and it finds that the only `listen` line has no `quic`, so HTTP/3 is off. It shows you what it found and asks again before sending it. nginx's advisory says that only servers with HTTP/3 enabled are vulnerable, so there's now proper evidence that the wiki is **not affected**.

The CLI sends the answer back to the server so that everyone sees the same result. Only that text is sent and the rest of the Secret stays where it is. The server uses the answer for seven days or until the wiki gets another image, because it can't see for itself when the Secret changes.

## 9. Upgrading the Shop
`smm` never changes your systems, so fixing the shop is up to you. You rebuild it with nginx 1.30.2 and deploy the new version at 08:15. If you couldn't upgrade straight away, you could remove the `quic` setting to turn off HTTP/3 until you were able to.

The collector notices that the version has changed and tells the server, which assesses the shop again. Running the same command confirms that the fix worked:

```
$ smm explain CVE-2099-10432
CVE-2099-10432: QuicSand
Published 2099-03-04. Exploit claimed

✓  shop  not affected
   nginx 1.30.2 has the fix.
✓  monitor  not affected
   Debian fixed this in nginx 1.26.3-3+deb13u4 and 1.26.3-3+deb13u4 is installed.
✓  wiki  not affected
   nginx 1.28.0 is in the affected range but HTTP/3 is off, which the fault needs.
✓  mailer  not installed

Checked 4 of 4 systems
```

None of the systems are affected any more. The wiki still runs an older version of nginx, so it would need upgrading before anyone enabled HTTP/3 on it.

## 10. When Attacks Begin
Two days later, the US cybersecurity agency CISA adds CVE-2099-10432 to its public list of vulnerabilities that are being used in real attacks. The investigator updates the case file and the exploit status changes from **claimed** to **confirmed**.

You don't hear anything about it because none of your systems are affected. If the shop was still waiting to be upgraded, the server would have sent a second alert to tell you that the risk had increased.

## Where to Go Next
- [How Claude is used](claude.md) shows real questions and answers, along with exactly what is sent to Claude
- [Design](02-design.md) explains each part in detail and the decisions behind it
- [Installation](../README.md#installation) has the steps for trying the CLI on your own systems
