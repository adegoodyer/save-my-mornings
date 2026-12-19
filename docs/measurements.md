# Measurements
- [Measurements](#measurements)
  - [How Many](#how-many)
  - [Ratings](#ratings)
  - [The Linux Kernel](#the-linux-kernel)
  - [Signs of an Exploit](#signs-of-an-exploit)
  - [Names](#names)
  - [How Far to Trust This](#how-far-to-trust-this)

Numbers behind the design, taken on 2026-12-19. Each one changed something.

## How Many
CVEs published in the 30 days to 2026-12-18:

| | Total | A day |
| --- | --- | --- |
| published | 21,542 | 718 |
| rated high or critical, not rated, or flagged as exploited | 13,559 | 452 |
| naming something in one real cluster, whatever the rating | 703 | 23 |

- the busiest day had 2,752
- the cluster has 114 images with about 5,300 different package names

**So**: match against what you run first, in code. Claude only sees what's left.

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
- matching was by name only, after removing 18 words that were plainly wrong, such as "oracle" and "router". Real matching will differ
- one cluster, without the servers around it
- the 123 were chosen because CISA listed them, so exploits CISA missed aren't counted
- KEV gives a date with no time, counted as the end of that day
- GitHub repos were only dated. Nobody checked that their exploits work

Sources: [cvelistV5](https://github.com/CVEProject/cvelistV5) daily changes, [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub), [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb).
