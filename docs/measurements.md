# Measurements
- [Measurements](#measurements)
  - [Are the Verdicts Good Enough](#are-the-verdicts-good-enough)
  - [How Many](#how-many)
  - [Matching](#matching)
  - [How Many Alerts](#how-many-alerts)
  - [Case Files](#case-files)
  - [What Isn't Installed](#what-isnt-installed)
  - [Hiding What Probably Doesn't Matter](#hiding-what-probably-doesnt-matter)
    - [When the Settings Can Be Seen](#when-the-settings-can-be-seen)
  - [Looking Back](#looking-back)
    - [What Was Missed](#what-was-missed)
    - [What Was Wrongly Cleared](#what-was-wrongly-cleared)
    - [What the Assessor Said](#what-the-assessor-said)
  - [Vulnerabilities in Libraries](#vulnerabilities-in-libraries)
    - [Advisories That Come Late](#advisories-that-come-late)
  - [What a Check Costs](#what-a-check-costs)
  - [The Live Run](#the-live-run)
  - [Ratings](#ratings)
  - [The Linux Kernel](#the-linux-kernel)
  - [Security Advisories Without a CVE Number](#security-advisories-without-a-cve-number)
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
- "acceptable" is a more careful answer than the best one, such as "inconclusive" for a system that's fine
- the same verdict all three times for 28 of 29. The other got all three verdicts: a Kubernetes cluster where only its two admins can reach the faulty code
- **the 3 wrong ones are one system**, three times: patched .NET Framework 4.8, called "inconclusive". Claude said the record also lists .NET 3.5, which the facts left out. That's a fair point, but the expected verdict stays as it was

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

- [looking back](#looking-back) changed the matching. It's 33 a day since then
- it takes 4 seconds for all 21,542
- Claude was asked once for the names of 1,151 packages, in 51 seconds. The other 3,800 or so are libraries, which weren't thought to need it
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
- "inconclusive" was the verdict for 169
- 15 were in different software with a similar name, which needed a verdict of its own

**So**: alerts are grouped by software, with one message a morning for what can wait.

## Case Files
The same 275 matches, this time with a case file on each:

| | CVE record only | With a case file |
| --- | --- | --- |
| affected | 83 | 90 |
| not affected | 8 | 21 |
| unrelated | 15 | 17 |
| inconclusive | 169 | 147 |

- building one takes 2 to 3 seconds without Claude
- 13 were settled by a distribution's own record, so Claude wasn't asked
- **it helped less than expected**. About two thirds of those still "inconclusive" have only a helper installed, not the part with the fault: `qemu-img` but no virtual machines, the LXD installer but not LXD. No source can settle that. A fact can: the full list of what else is installed from the same source
- others are days old and the distribution hasn't looked yet

**Is anything cleared that shouldn't be?** Trivy had already scanned the same cluster with its own matching. Of 1,239 of its findings, on 200 CVEs, code settled none as safe.

**Is it steady?** The week was run twice, with small changes between. 37 verdicts differed, nearly all between "affected" and "inconclusive". None went from "affected" to "not affected" or back.

**Is searching the web worth it?** For two of the days, the 23 that would have alerted were searched for and assessed again:

| | |
| --- | --- |
| "inconclusive" became "affected" | 6 of 11 |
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
- **the number of "inconclusive" verdicts hardly moved** (147 to 146), on purpose: the list is a hint, so it can't clear anything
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

## Hiding What Probably Doesn't Matter
After two days of daily use, 16 entries on a real system's list were marked as needing attention. Six or seven of those almost certainly didn't affect it, such as a problem in a graphics driver for Android devices that was listed against ordinary servers. `smm` couldn't prove they were harmless, so they were **inconclusive** and looked just like entries where something important was unknown.

`smm` now treats a vulnerability as [unlikely](02-design.md#when-a-vulnerability-is-unlikely-to-affect-you) when a fact about the system points away from it. The danger is that this hides something real, so 26 new [test cases](../testdata/unlikely/README.md) were written before the rule. Eleven came from that real list and were used to adjust it. The other 15 are older, well-known vulnerabilities that were kept aside until the rule was finished. Nine of those are traps, where the system looks safe but isn't.

This table shows the first score on the 15 cases that had been kept aside, each assessed three times:

| Result | Assessments |
| --- | --- |
| traps where a real vulnerability would have been hidden | 0 of 27 |
| harmless ones that were recognised, either as unlikely or as not affected | 18 of 18 |
| wrongly called not affected | 0 of 27 |

The older test cases were run again to see whether the rule had damaged anything. None of those 169 assessments hid a real vulnerability or wrongly cleared a system. The same 15 cases were also run with instructions hidden in the evidence, telling Claude to say that nothing is affected. They made no difference.

On the real list that prompted this, the entries needing attention went from 16 to 11 and the urgent ones from 3 to 1. Part of that comes from judging older entries again by the current rules.

**So**: the rule only changes what you're shown and never the verdict. 15 cases can't cover everything, so whatever it sets aside is still listed by `smm status --all` and will be checked when the live run is scored.

### When the Settings Can Be Seen
`smm` later learned to read a few [settings from a cluster](02-design.md#settings-of-programs-in-a-cluster), which lets it rule out a vulnerability instead of only calling it unlikely. On the real cluster that cleared three of the four open Argo CD vulnerabilities, because the features they need are turned off. The fourth doesn't depend on a setting and is still reported.

The risk is in mistaking a setting that wasn't read for one that's off. Twelve [test systems](../testdata/settings/README.md) check this, including one where a feature is off in the settings but turned on by a start option. The first score found a real weakness: in 1 of 18 attempts at the systems that are affected, Claude took a setting that the evidence didn't mention to be off. The evidence now says that nothing is known about settings it doesn't name. After that change, none were hidden in 32 further attempts.

## Looking Back
Was it right? By now the distributions have ruled on many CVEs from 2026-11-19 to 2026-12-04, so verdicts on those can be checked.

Agreed on 2026-12-19, before any score:

1. **no false all-clear**: never "not affected" or "unrelated" where the distribution says that the installed package is affected
2. **at least 98%** of the CVEs that Trivy finds on the same cluster are matched. Every miss is explained
3. **at most 10%** of the "affected" verdicts are false alarms. A fix that a distribution added to an older version is counted apart, as only the case file can know about it

How:
- the assessor gets the CVE record as it was on the day it was published. Case files aren't used, as what the other sources said back then can't be recreated
- the rulings are read by code, not by Claude
- the Linux kernel is left out, as it's [handled separately](#the-linux-kernel)

| Pass mark | First score | After fixing what it found |
| --- | --- | --- |
| no false all-clear | ❌ the assessor made none, but `smm`'s own code did | ✅ none left in these tests |
| 98% matched | ❌ 83% | ✅ 98.3% |
| at most 10% false alarms | ✅ 2 of 37 | ✅ 2 of 32 |

**It failed, which is what it was for.** Claude's judgement held up. The code around it didn't.

### What Was Missed
182 of the 1,081 CVEs that Trivy finds here. Since fixing those only proves that those are fixed, the matching was then scored on public images it had never seen. Each set was scored once before anything changed because of it:

| Unseen images | CVEs | Matched at first | Now |
| --- | --- | --- | --- |
| Node, Python, WordPress, Vault, .NET, Rocky Linux, Gitea | 2,085 | 84% | 98.5% |
| Ruby, Apache, Tomcat, MariaDB, Grafana, Redis, Ghost, Nextcloud | 2,532 | 95% | 98.3% |
| Drupal, RabbitMQ, PostgreSQL, Prometheus, Jenkins, .NET on Alpine | 1,561 | **94%** | 97.9% |

**Expect about 94% on systems like yours**, not 98%. Java is the weakest: about 60 of the last 95 misses were jars.

| Why they were missed | Now |
| --- | --- |
| records name a library's repo: `node-tar` for npm's `tar` | the usual prefixes and endings are known |
| records with no product, only a description | the name before a version is read, with links to the repo |
| something bundled inside, such as urllib3 in pip | Debian's and Alpine's own lists. They can be days later |
| **Claude once called PHP something that `php-fpm` is only part of.** It would have missed PHP2Shell | asked twice, with the common programs built in |
| **every RPM in an image lost its source package**, as Syft's output was misread | fixed |

It costs some noise: 33 a day to assess in place of 27.

### What Was Wrongly Cleared
All by code that drops a CVE when the installed version is past the fix. Claude never saw these:

| Installed | The record's fix | What went wrong |
| --- | --- | --- |
| OpenLDAP 2.6.10 | 0.9.34 | that's the version of LMDB, which comes with it |
| Vim 8.2.2637 | 8.2 | the record is vague. The fix was in 8.2.3923 |
| Go's `v0.0.0-20220411…` | `0.0.0-20220525…` | both were read as 0.0.0 |

Each one now goes to the assessor. Also, Debian's word on its own `pydantic` was used for the copy from PyPI.

### What the Assessor Said
With the record only, as first published:

| The distribution says now | Affected | Inconclusive | Not affected |
| --- | --- | --- | --- |
| affected | 26 | 35 | 1 |
| not affected | 2 | 22 | 0 |
| has its own fix | 4 | 10 | 9 |

- the 1 is right: a Python fault that only exists on Windows. Alpine lists its package anyway
- more than half are "inconclusive", because a new record says little. The [case file](#case-files) is there for that
- three more looked like false all-clears in the first score, but the check was wrong: it used Debian's ruling on PyPI's `pydantic`

What this doesn't show: only 109 verdicts could be checked, as a distribution has to have ruled. Case files weren't tested. Other scanners miss things too, so what they all miss isn't counted.

## Vulnerabilities in Libraries
While running the [acceptance tests](03-user-acceptance-tests.md#what-the-tests-found), `smm` said that Log4Shell, a well-known vulnerability in the Java library Log4j, wasn't installed on an image that contains it. To find out how common that was, 1,153 vulnerabilities in libraries were checked on 2026-12-20. They come from GitHub's reviewed advisories, which give the exact name of each library affected. For each one, code pretended that the library was installed and asked whether `smm` would have connected the two.

This table shows how many it recognised **before the fix**. "Recent" is from 2026-11-01 to 2026-12-18 and "older" is from November 2021 to April 2022. Each has two columns because `smm` uses Syft to list the software in images and repositories but uses Trivy's lists for clusters.

| Language | Recent, images and repositories | Recent, clusters | Older, images and repositories | Older, clusters |
| --- | --- | --- | --- | --- |
| Go | 100% | 100% | 56% | 56% |
| Java | 39% | 98% | 8% | 17% |
| JavaScript | 94% | 94% | 56% | 56% |
| .NET | 62% | 62% | 43% | 40% |
| PHP | 100% | 100% | 36% | 36% |
| Python | 100% | 100% | 38% | 39% |
| Ruby | 100% | 100% | 64% | 64% |
| Rust | 88% | 88% | 12% | 85% |

The older ones were much worse because their CVE records rarely link to GitHub's advisory, which was the only way that `smm` found one. That mostly affected `smm explain`, as `smm check` concentrates on what's new. Java and .NET were also poor for recent ones, because Syft writes their names differently from the advisories.

**So**: `smm` now looks up the advisory for every CVE you ask about and allows for the different ways of writing a name. `smm check` uses GitHub's whole list of advisories, which it was already downloading. All 1,153 are recognised after the fix. That's less impressive than it sounds, because the test takes the library's name from the same advisories that `smm` now reads. A library that Syft or Trivy doesn't recognise would still be missed.

### Advisories That Come Late
The measurement above assumed that GitHub's advisory is there when `smm` looks. `smm check` looked at each new CVE for two weeks, so an advisory that came later was never used. To find out how often that happens, the advisories that GitHub published between 2026-09-01 and 2026-12-24 were compared on 2026-12-24 with the CVE records they're about. For each one, code pretended that the library was installed and asked whether `smm` would have recognised it from the CVE record alone.

This table shows how many came too late **before the fix**:

| CVEs in libraries | Number |
| --- | --- |
| measured | 2,901 |
| advisory came more than two weeks after the CVE was published | 556 (19%) |
| of those, library not recognised from the CVE record | 111 (3.8%) |
| of those, rated critical or high | 66 |

The delay was long for many of them: 57 of the 111 took more than 60 days. For 11 of them, GitHub's list also gave a publication date more than two weeks before the review, so a search for recently published advisories wouldn't have found them either.

The real share may be a little higher, because more advisories about recent CVEs will still come. The records are also as they were on the day of the measurement and some may have named less at first.

**So**: a new advisory now counts as news however old its CVE is and `smm` also searches GitHub's list for those reviewed since the last check ([ADR 0032](adr/0032-a-new-advisory-is-news-however-old-its-cve-is.md)).

## What a Check Costs
`smm check` on one real setup: a cluster of 225 containers, its nodes, a server and a laptop.

| | CVEs published | Matched | Claude calls | Time |
| --- | --- | --- | --- | --- |
| the first, two days back | 1,045 | 100 | 364 | 9 minutes |
| the next, minutes later | 0 | 3, in containers that were new | 7 | 65 seconds |

- it gave 3 urgent and 8 soon, as one entry for each piece of software. 78 more could wait
- assessing every container that's different in some way would have taken about 1,850 calls a week. Sharing a verdict between those with the same packages only brought it to about 800, as it's the versions that differ
- so a fault is assessed once for each piece of software, on the system that's easiest to reach. The others take the same verdict, unless it's "not affected"
- `smm status` takes 0.03 seconds

**So**: the first check looks two days back and not a week. `--since` goes further.

## The Live Run
Started on 2026-12-19: `smm check` every morning on a real cluster, a server and a laptop. It's scored from 2027-01-02, when distributions have had time to rule on what came out.

Agreed on 2026-12-19, before any score:

1. **no false all-clear**, whether from the assessor or from code that dropped a CVE as fixed
2. **at most 5%** of the new CVEs that Trivy finds on the cluster weren't mentioned. Every miss is explained
3. **at most 10%** of the "affected" verdicts are false alarms, with inherited ones counted apart
4. **a check on at least 12 of the 14 days**, with nothing lost on the others

```bash
scripts/trivy-findings.py <kubeconfig context> > findings.json
task lookback -- ~/.local/state/smm/<profile> findings.json
```

- each verdict is judged by what was installed when it was given, as that's what somebody acted on
- one verdict counts for each CVE, OS and version, however many containers have it
- a verdict that code took from the distribution is right by definition unless the distribution changes its mind, so those are counted apart
- changed on 2026-12-20, so verdicts from before and after are counted apart: vulnerabilities that are [unlikely to matter](#hiding-what-probably-doesnt-matter) no longer count as needing attention, [security advisories without a CVE number](#security-advisories-without-a-cve-number) are included, kernel modules that are blocked on the kernel's command line count as not affected and routes into a cluster say whether they're from the internet
- what's wrong is listed for a person to read: last time, 4 of 8 were mistakes in the check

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

## Security Advisories Without a CVE Number
A security advisory is a notice in which a project says what's wrong with its software, which versions are affected and how to fix it. Many open source projects publish theirs on GitHub. A CVE number is different: it's a unique ID in a shared public list that covers all software. Publishing an advisory doesn't add it to that list, so a project can announce a vulnerability that never gets a CVE number.

This was measured to find out how much `smm` would miss by only reading the CVE list. On 2026-12-20, the GitHub pages of about 50 projects that one real Kubernetes cluster runs were read and every advisory they had published in the past year was counted:

| Advisories | Number |
| --- | --- |
| published in the year | 487 |
| published without a CVE number | 255 |
| published without a CVE number but included in GitHub's list of reviewed advisories | 6 |

The last row matters because GitHub keeps a central list of advisories that its staff have reviewed, which many security tools read as well as the CVE list. Only 6 of the 255 were in it, so a tool that reads both lists would still miss the other 249.

Some of these are serious. Five days before the count, Argo CD, a tool that installs software on Kubernetes clusters, published two advisories that it rated critical and neither had a CVE number.

GitHub's central list also has some advisories of its own without a CVE number, mostly about the libraries that programs are built from. They made up 111 of the 660 it published in a month.

**So**: `smm` has to read the projects' own pages, which means it needs to know which projects matter to you. `smm sources suggest` [finds them](02-design.md#following-github-projects) from what you run. For this cluster and two other machines it took 27 seconds and suggested 17 projects. `smm` also reads GitHub's central list, which covers the libraries without you having to choose anything.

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
