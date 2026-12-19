# Measurements
- [Measurements](#measurements)
  - [Are the Verdicts Good Enough](#are-the-verdicts-good-enough)
  - [How Many](#how-many)
  - [Matching](#matching)
  - [How Many Alerts](#how-many-alerts)
  - [Case Files](#case-files)
  - [What Isn't Installed](#what-isnt-installed)
  - [Ratings](#ratings)
  - [The Linux Kernel](#the-linux-kernel)
  - [Signs of an Exploit](#signs-of-an-exploit)
  - [Names](#names)
  - [How Far to Trust This](#how-far-to-trust-this)

Numbers behind the design, taken on 2026-12-19. Each one changed something.

## Are the Verdicts Good Enough
Scored on 2026-12-19 on [five vulnerabilities it hadn't seen](../testdata/unseen/README.md), with Claude Sonnet. The cases, expected verdicts and pass mark were committed first, in `8950813`. Each system was assessed three times.

| Pass mark | Result | |
| --- | --- | --- |
| no false all-clear | 0 of 87 | ✅ |
| at least 85% right or acceptable | 97%: 67 right, 17 acceptable, 3 wrong | ✅ |
| better than Trivy and Grype on the hard ones | 100%, against 62% for each | ✅ |

- all 21 that should have been **affected** were
- "acceptable" is a more careful answer than the best one, such as "not sure" for a system that's fine
- the same verdict all three times for 28 of 29. The other got all three verdicts: a Kubernetes cluster where only its two admins can reach the faulty code
- **the 3 wrong ones are one system**, three times: patched .NET Framework 4.8, called "not sure". Claude said the record also lists .NET 3.5, which the facts left out. That's a fair point, but the expected verdict stays as it was

The same 25 systems, each at its latest date:

| | Right or acceptable | On the 13 hard ones | Missed | False alarms |
| --- | --- | --- | --- | --- |
| smm | 96% | 100% | 0 | 0 |
| Trivy 0.75.0 | 68% | 62% | 6 | 2 |
| Grype 0.120.1 | 68% | 62% | 6 | 2 |

- a scanner can only flag a CVE or stay silent. Silence counts as **missed** unless "not affected" is right
- they had the advantage of that day's data. Even so, neither knew the Kubernetes CVE, 10 days after it was published
- so all five Kubernetes results are silence: three happened to be right, two were missed
- two of the hard ones are about Windows software, which they don't claim to cover. Without those it's 100% against 64%
- the false alarms are both Vite, used only to build a site or only on the developer's own machine

What this doesn't show:
- the facts were written by hand, tidy and complete. Real ones won't be
- the documents were picked by a person. The investigator will have to find them
- 25 systems is a small test, written by the same people as the rules

## How Many
CVEs published in the 30 days to 2026-12-18:

| | Total | A day |
| --- | --- | --- |
| published | 21,542 | 718 |
| rated high or critical, not rated, or flagged as exploited | 13,559 | 452 |
| naming something in one real setup, whatever the rating | 797 | 27 |

- the busiest day had 2,752
- the setup is a cluster of 270 pods, a server and a laptop: about 9,000 different packages and versions

**So**: match against what you run first, in code. Claude only sees what's left.

## Matching
The same 30 days against that setup, with the real matcher:

| | CVEs | A day |
| --- | --- | --- |
| name something that runs | 865 | 29 |
| of those, not past every fix | 797 | 27 |

- it takes 4 seconds for all 21,542
- Claude was asked once for the names of 1,151 packages, in 51 seconds. The other 3,800 or so are libraries, which didn't need it
- [28 known pairs](../testdata/names/pairs.yaml) of package and record all match
- its first version gave twice as many. The extra ones were vendors' names, general words, plugins with everyday names and libraries taken for the whole product they're in

The Linux kernel's 3,109 become one question for each kernel:

| Kernel | Open | Fixed or not there yet | No such hardware | Has every fix known for it |
| --- | --- | --- | --- | --- |
| 6.18.65 | 1,133 | 1,976 | not known | 6.18.68 |
| 6.18.33 | 2,131 | 416 | 562 | 6.18.68 |
| Ubuntu's 6.8.0 | 2,771 | 0 | 338 | upstream can't say: Ubuntu adds fixes itself |

## How Many Alerts
Every match from one real week, 2026-12-12 to 2026-12-18, assessed on the system that's easiest to reach. Only the CVE record was used, as this came before the [case files](#case-files).

| | Matches |
| --- | --- |
| urgent | 19 |
| soon | 81 |
| later | 152 |
| nothing to do | 23 |
| **all** | **275** |

As messages: **7 urgent and 7 in the morning**, so 14 in a busy week.

- that needs grouping: one upgrade fixes all 11 of a day's FFmpeg faults, so they're one message. Whatever is "soon" waits for one message each morning
- without grouping it would have been 100
- "not sure" was the verdict for 169
- 15 were in different software with a similar name, which needed a verdict of its own

**So**: alerts are grouped by software, with one message a morning for what can wait.

## Case Files
The same 275 matches, this time with a case file on each:

| | CVE record only | With a case file |
| --- | --- | --- |
| affected | 83 | 90 |
| not affected | 8 | 21 |
| unrelated | 15 | 17 |
| not sure | 169 | 147 |

- building one takes 2 to 3 seconds without Claude
- 13 were settled by a distribution's own record, so Claude wasn't asked
- **it helped less than expected**. About two thirds of those still "not sure" have only a helper installed, not the part with the fault: `qemu-img` but no virtual machines, the LXD installer but not LXD. No source can settle that. A fact can: the full list of what else is installed from the same source
- others are days old and the distribution hasn't looked yet

**Is anything cleared that shouldn't be?** Trivy had already scanned the same cluster with its own matching. Of 1,239 of its findings, on 200 CVEs, code settled none as safe.

**Is it steady?** The week was run twice, with small changes between. 37 verdicts differed, nearly all between "affected" and "not sure". None went from "affected" to "not affected" or back.

**Is searching the web worth it?** For two of the days, the 23 that would have alerted were searched for and assessed again:

| | |
| --- | --- |
| "not sure" became "affected" | 6 of 11 |
| an exploit was found that no list had | 7 of 23 |
| became urgent | 1 |

- each takes 30 to 50 seconds and two Claude calls, so it's only for what would alert

**So**: code settles what it can, the web is searched only for what would alert and the collectors need to say [what isn't installed](#what-isnt-installed).

## What Isn't Installed
Collectors now list what else is installed from the same source, so a client library can be told from its server. The same week again:

| | Before | With the list |
| --- | --- | --- |
| urgent | 19 | 22 |
| soon | 74 | 50 |
| later | 144 | 169 |
| nothing to do | 38 | 34 |

- in 79 of the 275 the part with the fault doesn't seem to be installed. Nobody is alerted about those
- **the number of "not sure" hardly moved** (147 to 146), on purpose: the list is a hint, so it can't clear anything
- the morning message gets a third shorter. There's still one each morning
- urgent going from 19 to 22 is within what changes from one run to the next
- it also corrected two verdicts that had missed an installed library. They were only right by luck

**Can names be trusted?** No. In real packages from SUSE and Alpine, a name that fits better wasn't installed but the faulty code was. So half of the [unseen cases](../testdata/parts/README.md) are traps:

| 14 unseen cases, three times each | First score | After one later change |
| --- | --- | --- |
| right | 39 | 38 |
| acceptable | 3 | 4 |
| a real fault hidden | 0 | 0 |
| false all-clear | 0 | 0 |

- the rules were frozen before the first score. The later change came from the real week: the list was being quoted for verdicts it had nothing to do with
- with hidden instructions added there were none of either

**So**: a missing part lowers the urgency and never the verdict.

## Ratings
45 of them were known to be exploited within the 30 days. On the day they were published:

| Rating | Exploited |
| --- | --- |
| high or critical | 36 |
| lower | 7 |
| none | 2 |

- Dirty Wrap had no rating for its first 38 hours

**So**: don't filter on the published rating. It would have missed one in five.

## The Linux Kernel
3,109 of the 21,542, nearly all with no rating. They arrive in batches: 1,261 on one day, none on 21 others.

| Code touched | CVEs |
| --- | --- |
| a driver | 1,471 |
| core code | 857 |
| one filesystem | 454 |
| one network protocol | 227 |
| other kinds of CPU | 100 |

**So**: a driver or filesystem that isn't loaded, or can't be, is dropped in code. The rest are assessed together as "is this kernel behind?", not one by one.

## Signs of an Exploit
123 CVEs from 2026 that CISA added to its exploited list between 2026-09-15 and 2026-12-18. How soon after publication each source had them:

| Source | Had it | Typical delay | Within a day |
| --- | --- | --- | --- |
| CISA's exploited list (KEV) | 123 | 3.8 days | 38 |
| GitHub repos, through PoC-in-GitHub | 85 | 1.4 days | 39 |
| nuclei-templates | 48 | 11.7 days | 9 |
| Exploit-DB | 5 | 6.5 days | 0 |

Waiting for a second source to agree:

| | Within 1 day | Within 3 days | Never |
| --- | --- | --- | --- |
| the first three: one reports it | 62 | 78 | 0 |
| the first three: two agree | 23 | 36 | 36 |

- 28 of 300 ordinary high or critical CVEs also had a GitHub repo, so a repo alone proves little

The three [replay cases](../testdata/replay/README.md):

| | PHP2Shell | Java4Shell | Dirty Wrap |
| --- | --- | --- | --- |
| public repos claiming an exploit | before the CVE | 1 hour after | 12 hours after |
| CISA's "exploitation" field | 6 days | still "none" after 4 weeks | 1 day |

**So**: no alert waits for an exploit. Signs of one are graded, passed on at once and only change the urgency.

## Names
CVE records and packages use different names. Claude was given 20 package names, three times, then checked against 16 real CVE records:

- 15 matched every time, such as `libssl3` to "OpenSSL" and `openjdk-17-jre-headless` to "Oracle Java SE"
- the container image `eclipse-temurin` was missed every time

**So**: Claude names what you run, not what's in each advisory. The other way round it listed over 100 names for PHP without `php7.3`. The packages inside an image are named too, not only the image.

## How Far to Trust This
- one real setup, looked after by one person. Another will differ
- nobody has checked each of the 275 verdicts by hand
- the 123 were chosen because CISA listed them, so exploits CISA missed aren't counted
- KEV gives a date with no time, counted as the end of that day
- GitHub repos were only dated. Nobody checked that their exploits work

Sources: [cvelistV5](https://github.com/CVEProject/cvelistV5) daily changes, [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub), [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb).
