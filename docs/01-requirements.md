# Requirements
- [Requirements](#requirements)
  - [About This Page](#about-this-page)
  - [Why It's Needed](#why-its-needed)
  - [Who It's For](#who-its-for)
  - [Words Used Here](#words-used-here)
  - [What It Must Do](#what-it-must-do)
  - [How Well](#how-well)
  - [Limits We Accept](#limits-we-accept)
  - [Out of Scope](#out-of-scope)
  - [Open Questions](#open-questions)

## About This Page
`smm` is a command-line tool that finds out whether newly published security vulnerabilities affect the repositories, container images, servers and Kubernetes clusters you look after. Its full name is save-my-mornings.

This page lists what `smm` has to do, how well it has to do it and what it deliberately leaves out. It's for anyone deciding whether `smm` suits them and for anyone working on it who needs to know if a change fits. You don't need to have read anything else first, but the [walkthrough](walkthrough.md) is a better place to start if you'd like to see what using it is like.

The other pages build on this one. The [design](02-design.md) explains how `smm` meets these requirements, the [acceptance tests](03-user-acceptance-tests.md) check that it does and the [roadmap](04-roadmap.md) shows what has been built so far.

## Why It's Needed
Working exploits now appear within hours of a vulnerability being published. The news reaches everyone quickly, but somebody still has to work out whether it matters to them. That means reading the announcement, finding where the software runs, checking its version and settings and then deciding what to do. It's slow work and it has to be done again for every vulnerability.

**`smm` answers one question: does this new vulnerability affect anything I look after?** It gathers the facts and uses Claude, Anthropic's AI model, to weigh them up. Ordinary code then checks that the answer is backed by real evidence.

## Who It's For
`smm` is made for one person who looks after servers, clusters and apps. Support for teams, with separate logins, permissions and owners for each system, is an idea for [later](04-roadmap.md#later).

## Words Used Here
These words have a particular meaning throughout the documentation. The first group describes what you look after and what `smm` says about it:

| Word | Meaning |
| --- | --- |
| **system** | something you look after: a repository, a container image, a server or a cluster |
| **facts** | what's known about a system, such as its packages, its kernel and who can reach it |
| **verdict** | the answer for one vulnerability on one system: **affected**, **not affected** or **inconclusive**. If a similar name turns out to belong to something else, it's **other software** |
| **CVE** | a vulnerability's number in the public list, such as CVE-2021-44228. The entry behind it is its CVE record |
| **advisory** | a notice about a vulnerability from the people who make the software or from GitHub. GitHub's have numbers starting with `GHSA` |
| **exploit status** | how sure `smm` is that somebody can use the vulnerability in an attack: **none known**, **claimed**, **likely** or **confirmed** |

The second group is the parts of `smm` that do the work:

| Word | Meaning |
| --- | --- |
| **local CLI** | the `smm` command on your own machine, which does everything by itself |
| **collector** | reads the facts about a system |
| **investigator** | finds out what's publicly known about a vulnerability and writes it up as a case file |
| **case file** | what the investigator found: exploits, conditions, fixes and workarounds, each with its source |
| **assessor** | compares a case file with a system's facts and gives a verdict |
| **server** | a planned part that will run all the time, connect the others, keep the records and send alerts |

## What It Must Do
The tables below follow the order in which `smm` works: it finds a vulnerability, investigates it, looks at your systems, decides whether they're affected and tells you. The last table covers installing and running `smm` itself.

Each requirement has a number, which the acceptance tests use to show what they prove. **Phase** says which stage of the [roadmap](04-roadmap.md) it belongs to:
- **Phase 1** is the local CLI
- **Phase 2** adds the server, with collectors that run on servers and virtual machines
- **Phase 3** adds collectors for Kubernetes clusters

Only phase 1 has been built, so anything marked 2 or 3 describes a plan.

### Find
News about vulnerabilities comes from many places and each one uses its own names for the same software. Missing something here means never hearing about it, so these requirements are about not missing anything.

| # | Requirement | Phase |
| --- | --- | --- |
| F1 | Finds new and changed vulnerabilities from several public sources | 1 |
| F2 | Assesses every one that names something you run, whatever its rating | 1 |
| F3 | Answers for any published CVE or GitHub advisory, however old | 1 |
| F4 | Sources can be added, changed and turned off | 1 |
| F5 | Claude suggests new sources from what you run. You approve each one | 1 |
| F6 | Catches up on what it missed after being off | 1 |
| F7 | Knows the other names for what you run, such as OpenSSL for `libssl3` | 1 |
| F8 | Copes with a thousand Linux kernel vulnerabilities in a day without a thousand assessments | 1 |
| F9 | Covers security advisories that never got a CVE number, both for libraries and for the GitHub projects you choose to follow | 1 |

### Investigate
A new CVE record often says very little. The investigator looks for the rest, such as which versions have the fix and whether an attack exists, without giving away what you run.

| # | Requirement | Phase |
| --- | --- | --- |
| I1 | Builds a case file for each vulnerability that names something you run | 1 |
| I2 | Gives every item in it a source and a date | 1 |
| I3 | Grades exploits as claimed, likely or confirmed. Passes them on at once, without waiting for a better grade | 1 |
| I4 | Counts sources that repeat each other as one | 1 |
| I5 | Never learns which systems you have | 1 |

### Look
In phase 1 `smm` reads your systems itself when you run it. Later phases add collectors that report to the server, which suits systems that your own machine can't reach.

| # | Requirement | Phase |
| --- | --- | --- |
| L1 | Reads repos, images, Linux servers and clusters using your own logins | 1 |
| L2 | Collectors report from servers and VMs, with no way in needed | 2 |
| L3 | Accepts a package list in the standard CycloneDX format from anywhere a collector can't run | 2 |
| L4 | Collectors report from clusters and their nodes | 3 |
| L5 | The server can ask a collector for one more fact, from a fixed list of read-only checks | 2 |

### Decide
Being told that you're safe when you aren't is the worst mistake `smm` could make. These requirements make its answer "inconclusive" unless it has proof.

| # | Requirement | Phase |
| --- | --- | --- |
| D1 | Gives each system a verdict with a reason and a fix | 1 |
| D2 | "Not affected" always has evidence from a trusted source. No evidence means "inconclusive" | 1 |
| D3 | "Inconclusive" says what's missing and offers to look | 1 |
| D4 | Shows how much it could see, such as "148 of 150 containers" | 1 |
| D5 | Systems with the same facts are assessed once | 1 |
| D6 | Assesses again when the facts, the case file, a fix or `smm`'s own rules change | 1 |
| D7 | Says what an attacker would gain and who can reach it. This sets the urgency, not the published rating | 1 |
| D8 | Doesn't alert when a fact about the system points away from the vulnerability, such as only a server's client library being installed. Never calls that safe | 1 |

### Tell
A tool that interrupts you for no reason soon gets ignored. These requirements decide what's worth telling you and when.

| # | Requirement | Phase |
| --- | --- | --- |
| T1 | The local CLI prints to the terminal or as JSON, Markdown or SARIF, a standard format that code scanning tools read | 1 |
| T2 | The server uses Slack, only when a person needs to do something | 2 |
| T3 | Alerts on being affected, without waiting for an exploit | 2 |
| T4 | Urgent: one message for each piece of software, as one upgrade fixes it all. Everything else: one message a morning. Nothing is repeated unless it becomes more urgent or a fix arrives | 2 |
| T5 | Quiet hours, which urgent ones ignore | 2 |
| T6 | History shows every vulnerability assessed, what happened and when | 1 |
| T7 | What you've dealt with can be muted. It comes back when there's a fix, when it gets worse or when the time is up | 1 |
| T8 | Answers questions about its verdicts in Claude Code, from what it has already found | 1 |

### Run
These cover setting `smm` up and keeping it working. Phase 2 uses Helm, which is the usual tool for installing software on a Kubernetes cluster.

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
These say how safe, fast and reliable `smm` has to be. N2, N5 and N8 only apply once there's a server with collectors. N10 is partly covered already, because `smm` reports whatever it couldn't read and `smm doctor` looks for problems with the setup.

| # | Requirement |
| --- | --- |
| N1 | **No false "not affected"** in the [replay tests](../testdata/replay/README.md), which use real vulnerabilities and made-up systems |
| N2 | Alerts within two hours of a vulnerability being **published** |
| N3 | Never changes a system |
| N4 | Claude never has access to a system or to any login but its own |
| N5 | Collectors only connect out. They accept no commands beyond the fixed checks |
| N6 | Passwords and keys never leave a system |
| N7 | `smm status` answers in under a second |
| N8 | A collector uses under 1% CPU and 50 MB of memory when idle |
| N9 | Signed releases. Nothing updates itself |
| N10 | If the server, a collector, a source or a login stops working, you find out |

N2 counts from when the vulnerability was published because that time is always known. The first sign of an exploit would be a less reliable starting point, as the [measurements](measurements.md#signs-of-an-exploit) explain.

## Limits We Accept
`smm` can't see everything. These are the gaps we know about and have decided to live with:

- **Attacks on a vulnerability that nobody has published.** There's nothing to find until somebody announces it.
- **How your own code behaves.** `smm` can see that a system has a vulnerable version of Java but it can't always tell whether your app uses the faulty part. The verdict is "inconclusive" when that's what decides it.
- **Systems that it hasn't been told about or can't read.** `smm status` shows how many systems were covered and names the ones that weren't.
- **Software installed by hand.** `smm` only finds it when Syft, the tool it uses to list what's in an image or repository, recognises it. On a server it relies on what the package manager knows.
- **Windows.** `smm` can't check Windows machines. It says so if you ask about a vulnerability in Windows itself.

## Out of Scope
These are things that `smm` isn't meant to do, either because other tools already do them well or because they'd make it riskier to run:

- **Fixing anything by itself.** It suggests a fix and leaves the decision to you, so it never needs permission to change a system.
- **Working through the backlog of old vulnerabilities.** Scanners such as Trivy and Grype list every known vulnerability in an image. `smm` concentrates on new ones, although you can ask it about any CVE.
- **Detecting attacks.** It tells you that an attack would be possible. It can't tell you that one has happened.
- **A web interface.** Results appear in the terminal, in files and later in Slack.

## Open Questions
These still need an answer before the part that depends on them can be built:

| # | Question | Needed by |
| --- | --- | --- |
| Q4 | Whether one shared investigator could publish case files for everyone, so that each installation doesn't repeat the work | Later |

Three have been answered:

- **Q1: how many alerts would there be?** About [14 messages in a busy week](measurements.md#how-many-alerts) on the setup that was measured.
- **Q2: when do two sources count as one?** When they [got it from the same place](02-design.md#exploit-status), such as two articles about the same blog post.
- **Q3: may a server run Claude Code with a Claude plan?** Yes, if it runs Claude Code as Anthropic publishes it, with the owner's own login from `claude setup-token`, for that person's own systems. The [design](02-design.md#how-the-server-uses-claude) explains the conditions, including that Pro, Max and Ultra plans are meant for personal use.
