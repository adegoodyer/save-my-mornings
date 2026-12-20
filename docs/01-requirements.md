# Requirements
- [Requirements](#requirements)
  - [Purpose](#purpose)
  - [Who It's For](#who-its-for)
  - [Words Used Here](#words-used-here)
  - [What It Must Do](#what-it-must-do)
  - [How Well](#how-well)
  - [Limits We Accept](#limits-we-accept)
  - [Out of Scope](#out-of-scope)
  - [Open Questions](#open-questions)

## Purpose
Exploits now appear within hours of a vulnerability being published. The news is public quickly. Working out whether it matters to you is the slow part.

**smm answers one question: does this new vulnerability affect anything I look after?**

## Who It's For
- **first**: one person who looks after servers, clusters and apps
- **later**: teams, with logins, permissions and owners

## Words Used Here
| Word | Means |
| --- | --- |
| **system** | something you look after: a repo, image, server or cluster |
| **facts** | what a system runs: packages, kernel, modules, what's exposed |
| **collector** | reports a system's facts |
| **investigator** | builds a case file on each vulnerability |
| **case file** | what's known about a vulnerability: exploits, conditions, fixes and workarounds, with sources |
| **assessor** | compares a case file with a system's facts and gives a verdict |
| **server** | connects them, keeps the records and sends alerts |
| **verdict** | **affected**, **not affected** or **not sure** |
| **exploit status** | **none known**, **claimed**, **likely** or **confirmed** |

## What It Must Do
Phases are in the [roadmap](04-roadmap.md). Tests are in the [acceptance tests](03-user-acceptance-tests.md).

### Find
| # | Requirement | Phase |
| --- | --- | --- |
| F1 | Finds new and changed vulnerabilities from several public sources | 1 |
| F2 | Assesses every one that names something you run, whatever its rating | 1 |
| F3 | Answers for any published CVE or GitHub advisory, however old | 1 |
| F4 | Sources can be added, changed and turned off | 1 |
| F5 | Claude suggests new sources from what you run. You approve each one | 1 |
| F6 | Catches up on what it missed after being off | 1 |
| F7 | Knows the other names for what you run, such as OpenSSL for `libssl3` | 1 |
| F8 | Copes with a thousand Linux kernel vulnerabilities in a day, without a thousand assessments | 1 |
| F9 | Covers security advisories that never got a CVE number, both for libraries and for the GitHub projects you choose to follow | 1 |

### Investigate
| # | Requirement | Phase |
| --- | --- | --- |
| I1 | Builds a case file for each vulnerability that names something you run | 1 |
| I2 | Gives every item in it a source and a date | 1 |
| I3 | Grades exploits as claimed, likely or confirmed. Passes them on at once, without waiting for a better grade | 1 |
| I4 | Counts sources that repeat each other as one | 1 |
| I5 | Never learns which systems you have | 1 |

### Look
| # | Requirement | Phase |
| --- | --- | --- |
| L1 | Reads repos, images, Linux servers and clusters, using your own logins | 1 |
| L2 | Collectors report from servers and VMs, with no way in needed | 2 |
| L3 | Accepts a standard package list (CycloneDX) from anywhere a collector can't run | 2 |
| L4 | Collectors report from clusters and their nodes | 3 |
| L5 | The server can ask a collector for one more fact, from a fixed list of read-only checks | 2 |

### Decide
| # | Requirement | Phase |
| --- | --- | --- |
| D1 | Gives each system a verdict with a reason and a fix | 1 |
| D2 | "Not affected" always has evidence from a trusted source. No evidence means "not sure" | 1 |
| D3 | "Not sure" says what's missing and offers to look | 1 |
| D4 | Shows how much it could see, such as "148 of 150 containers" | 1 |
| D5 | Systems with the same facts are assessed once | 1 |
| D6 | Assesses again when the facts, the case file, a fix or `smm`'s own rules change | 1 |
| D7 | Says what an attacker would gain and who can reach it. This sets the urgency, not the published rating | 1 |
| D8 | Doesn't alert when a fact about the system points away from the vulnerability, such as only a server's client library being installed. Never calls that safe | 1 |

### Tell
| # | Requirement | Phase |
| --- | --- | --- |
| T1 | The local CLI prints to the terminal, as JSON, Markdown or SARIF | 1 |
| T2 | The server uses Slack, only when a person needs to do something | 2 |
| T3 | Alerts on being affected, without waiting for an exploit | 2 |
| T4 | Urgent: one message for each piece of software, as one upgrade fixes it all. Everything else: one message a morning. Nothing is repeated unless it becomes more urgent or a fix arrives | 2 |
| T5 | Quiet hours, which urgent ones ignore | 2 |
| T6 | History shows every vulnerability assessed, what happened and when | 1 |
| T7 | What you've dealt with can be muted. It comes back when there's a fix, when it gets worse or when the time is up | 1 |
| T8 | Answers questions about its verdicts in Claude Code, from what it has already found | 1 |

### Run
| # | Requirement | Phase |
| --- | --- | --- |
| R1 | The local CLI works by itself, with no server | 1 |
| R2 | With a server, the same commands show everything the collectors see | 2 |
| R3 | The server installs with a Helm chart | 2 |
| R4 | Settings for freshness, retention, limits and alerts, with sensible defaults | 1 |
| R5 | `smm doctor` finds what's wrong with the setup and says how to fix it | 1 |
| R6 | Separate profiles for work and personal, which never mix | 1 |
| R7 | Uses the Claude login you already have | 1 |

## How Well
| # | Requirement |
| --- | --- |
| N1 | **No false "not affected"** in the replay tests |
| N2 | Alerts within two hours of a vulnerability being **published** |
| N3 | Never changes a system |
| N4 | Claude never has access to a system or to any login but its own |
| N5 | Collectors only connect out. They accept no commands beyond the fixed checks |
| N6 | Passwords and keys never leave a system |
| N7 | `smm status` answers in under a second |
| N8 | A collector uses under 1% CPU and 50 MB of memory when idle |
| N9 | Signed releases. Nothing updates itself |
| N10 | If the server, a collector, a source or a login stops working, you find out |

N2 counts from publication because that can be relied on. Signs of an exploit can't: see the [measurements](measurements.md#signs-of-an-exploit).

## Limits We Accept
- **attacks before anything is published**: nothing to find yet
- **how your own code behaves**: it can see that Java is affected, not always whether your app uses the weak part. That's "not sure"
- **systems with no collector and no package list**: not covered. `smm status` shows what is
- **software installed by hand**: found only when Syft recognises it

## Out of Scope
- fixing things by itself
- the backlog of old vulnerabilities: Trivy, Grype and others do that
- detecting attacks
- a web UI

## Open Questions
| # | Question | Needed by |
| --- | --- | --- |
| Q3 | Whether a Helm chart may install Claude Code at startup under Anthropic's terms | Phase 2 |
| Q4 | Whether one shared investigator could publish case files for everyone, so each install doesn't repeat the work | Later |

Answered: how many need reading each day. Q1: [how many alerts that gives](measurements.md#how-many-alerts): 14 messages in a busy week. Q2: [when two sources count as one](02-design.md#exploit-status).
