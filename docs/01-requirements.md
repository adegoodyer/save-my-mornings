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

**smm answers one question: does this new exploit affect anything I look after?**

## Who It's For
- **first**: one person who looks after servers, clusters and apps
- **later**: teams, with logins, permissions and owners

## Words Used Here
| Word | Means |
| --- | --- |
| **system** | something you look after: a repo, image, server or cluster |
| **facts** | what a system runs: packages, kernel, modules, what's exposed |
| **scout** | a small program on a system that reports its facts |
| **hub** | the always-on part: gathers facts, finds exploits, sends alerts |
| **verdict** | **affected**, **not affected** or **not sure** |
| **serious** | rated high or critical, or has a known exploit |

## What It Must Do
Phases are in the [roadmap](04-roadmap.md). Tests are in the [acceptance tests](03-user-acceptance-tests.md).

### Find
| # | Requirement | Phase |
| --- | --- | --- |
| F1 | Finds new and changed vulnerabilities from several public sources | 1 |
| F2 | Judges serious ones when they're published, without waiting for an exploit | 1 |
| F3 | Answers for any published CVE or GitHub advisory, however old | 1 |
| F4 | Sources can be added, changed and turned off | 1 |
| F5 | Claude suggests new sources from what you run. You approve each one | 1 |
| F6 | Catches up on what it missed after being off | 1 |

### Look
| # | Requirement | Phase |
| --- | --- | --- |
| L1 | Reads repos, images, Linux servers and clusters, using your own logins | 1 |
| L2 | Scouts report from servers and VMs, with no way in needed | 2 |
| L3 | Accepts a standard package list (CycloneDX) from anywhere a scout can't run | 2 |
| L4 | Scouts report from clusters and their nodes | 3 |
| L5 | The hub can ask a scout for one more fact, from a fixed list of read-only checks | 2 |

### Decide
| # | Requirement | Phase |
| --- | --- | --- |
| D1 | Gives each system a verdict with a reason and a fix | 1 |
| D2 | "Not affected" always has evidence from a trusted source. No evidence means "not sure" | 1 |
| D3 | "Not sure" says what's missing and offers to look | 1 |
| D4 | Shows how much it could see, such as "148 of 150 containers" | 1 |
| D5 | Systems with the same facts are judged once | 1 |
| D6 | Judges again when facts, the advisory or a fix change | 1 |

### Tell
| # | Requirement | Phase |
| --- | --- | --- |
| T1 | The local CLI prints to the terminal, as JSON, Markdown or SARIF | 1 |
| T2 | The hub uses Slack, only when a person needs to do something | 2 |
| T3 | One message for each exploit. Another only if something changes for the worse or a fix arrives | 2 |
| T4 | Quiet hours, which "affected" can ignore | 2 |
| T5 | History shows every exploit, what happened and when | 1 |

### Run
| # | Requirement | Phase |
| --- | --- | --- |
| R1 | The local CLI works by itself, with no hub | 1 |
| R2 | With a hub, the same commands show everything the scouts see | 2 |
| R3 | The hub installs with a Helm chart | 2 |
| R4 | Settings for freshness, retention, limits and alerts, with sensible defaults | 1 |
| R5 | `smm doctor` finds what's wrong with the setup and says how to fix it | 1 |
| R6 | Separate profiles for work and personal, which never mix | 1 |
| R7 | Uses the Claude login you already have | 1 |

## How Well
| # | Requirement |
| --- | --- |
| N1 | **No false "not affected"** in the replay tests |
| N2 | Hub alerts within two hours of an exploit being public |
| N3 | Never changes a system |
| N4 | Claude never has access to a system or a login |
| N5 | Scouts only connect out. They accept no commands beyond the fixed checks |
| N6 | Passwords and keys never leave a system |
| N7 | `smm status` answers in under a second |
| N8 | A scout uses under 1% CPU and 50 MB of memory when idle |
| N9 | Signed releases. Nothing updates itself |
| N10 | If the hub, a scout, a source or a login stops working, you find out |

## Limits We Accept
- **attacks before anything is published**: nothing to find yet
- **how your own code behaves**: it can see that Java is affected, not always whether your app uses the weak part. That's "not sure"
- **systems with no scout and no package list**: not covered. `smm status` shows what is
- **software installed by hand**: found only when Syft recognises it

## Out of Scope
- fixing things by itself
- the backlog of old vulnerabilities: Trivy, Grype and others do that
- detecting attacks
- a web UI

## Open Questions
| # | Question | Needed by |
| --- | --- | --- |
| Q1 | How many serious vulnerabilities a day need reading. Does that fit a Claude plan? | Phase 1 |
| Q2 | How to tell a real public exploit from a repo that only names the CVE. CISA's flags are too late by themselves: see [what the dates show](02-design.md#what-the-dates-show) | Phase 1 |
| Q3 | Whether a Helm chart may install Claude Code at startup under Anthropic's terms | Phase 2 |
