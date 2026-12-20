# save-my-mornings

**Automated exploit triage for repositories, container images, Linux servers and Kubernetes clusters.**

[![Status: in development](https://img.shields.io/badge/status-in%20development-orange.svg)](docs/04-roadmap.md)
[![CI](https://github.com/adegoodyer/save-my-mornings/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/adegoodyer/save-my-mornings/actions/workflows/ci.yml)
[![Vulnerabilities](https://github.com/adegoodyer/save-my-mornings/actions/workflows/vulnerabilities.yml/badge.svg?branch=master)](https://github.com/adegoodyer/save-my-mornings/actions/workflows/vulnerabilities.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/adegoodyer/save-my-mornings)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/adegoodyer/save-my-mornings.svg)](https://pkg.go.dev/github.com/adegoodyer/save-my-mornings)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`smm` compares every newly published vulnerability with the software you run, investigates the ones that match and determines which systems are affected. Each verdict includes its evidence and a recommended fix.

> [!IMPORTANT]
> This project is in early development. The local CLI works, with no release to download yet. The server and collector commands below show the intended behaviour. Progress is in the [roadmap](docs/04-roadmap.md).

- [The Problem](#the-problem)
- [The Solution](#the-solution)
- [Architecture](#architecture)
- [Workflows](#workflows)
- [Commands](#commands)
- [Installation](#installation)
- [Limits](#limits)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Licence](#licence)

## The Problem
Attackers now use AI to find and exploit vulnerabilities. Patching that could once be planned over days or weeks may now be needed within hours.

- **Speed**: in the first half of 2026, 23% of known exploited vulnerabilities were attacked on or before the day their CVE was published ([VulnCheck](https://www.vulncheck.com/blog/state-of-exploitation-1h-2026))
- **Volume**: about 700 CVEs are published a day. In one real setup, about 33 of them named something it ran ([measurements](docs/measurements.md))
- **Signal**: half of the CVEs that turned out to be exploited showed no public sign of it on the first day. A fifth weren't rated high or critical
- **Toil**: each one needs the same manual work to find out. It's repetitive, it's never finished and it grows with every system

Version scanners help, but a version number is often not enough. The answer can depend on a distribution's backported fix, a loaded kernel module or a single setting.

## The Solution
`smm` automates the triage and leaves the fix to you.

![By hand, each vulnerability means reading the advisory, finding where it runs, checking versions and settings, deciding, then fixing. With smm the first four are automated](docs/images/triage.svg)

It uses AI for defence in the same way attackers use it for offence. Claude investigates vulnerabilities and weighs the evidence, at a speed and scale that isn't practical by hand. Everything that can be done reliably in code is done in code, including checking Claude's answers.

![Collect what you run, match new CVEs by name, investigate, assess, check the answer, tell you](docs/images/how-it-works.svg)

| Verdict | Meaning |
| --- | --- |
| **affected** | the vulnerable software is present and unfixed |
| **not affected** | there is evidence that the system is safe |
| **not sure** | there isn't enough evidence. `smm` offers to collect what's missing |

A system is never reported as safe because nothing was found.

## Architecture
![Collectors report facts to the server. The investigator builds case files from public sources. The assessor compares the two. The server alerts Slack and answers the CLI](docs/images/architecture.svg)

| Component | Purpose | Installed with |
| --- | --- | --- |
| **Collectors** | report what each system runs | `.deb`, `.rpm`, container, Helm chart |
| **Investigator** | builds a case file on each vulnerability: exploits, conditions, fixes and workarounds | Helm chart, with the server |
| **Assessor** | compares a case file with a system and gives a verdict | Helm chart, with the server |
| **Server** | connects them, keeps the records and sends alerts | Helm chart |
| **CLI** | does all of this from your machine, or queries the server | Go, release archive |

- the CLI works without a server
- the investigator reads the internet but never learns what you run. The assessor sees one system's facts but has no internet access or tools
- collectors connect out to the server, so they need no inbound access or shared credentials
- collectors can only run a fixed set of read-only checks
- alerts are sent when a system is affected, without waiting for an exploit to be confirmed

## Workflows
![Three workflows: a daily check with smm check, investigating one CVE with smm explain, continuous monitoring where the server alerts Slack](docs/images/workflows.svg)

Example output:

![smm explain CVE-2026-109618: the shop is affected, the blog is not sure, the monitor is not affected. It offers to check the blog's PHP version](docs/images/explain.svg)

The [walkthrough](docs/walkthrough.md) follows one vulnerability from publication to fix.

## Commands
| Command | Purpose |
| --- | --- |
| **Triage** | |
| `smm status` | show current verdicts and anything that needs action |
| `smm check` | look for new vulnerabilities that affect your systems |
| `smm explain <CVE>` | assess one CVE and show the evidence |
| `smm history [CVE]` | show past vulnerabilities and how they were resolved |
| `smm mute <CVE>` | hide something you've dealt with until there's a fix, it gets worse or a date you set |
| **Setup** | |
| `smm config` | view and change settings |
| `smm doctor` | diagnose configuration and access problems |
| `smm sources` | show the sources of vulnerability data and follow projects on GitHub |
| **Server and collectors** | |
| `smm login <server>` | connect the CLI to a server |
| `smm upload <file>` | send a package list (SBOM) to the server |
| `smm server` | run the server and manage collectors |
| `smm collector` | join a server and report to it |

## Installation
There's no release yet, but it can be tried. It needs Go, [Claude Code](https://code.claude.com/docs) with a login and, for images and repositories, [Syft](https://github.com/anchore/syft). It uses your existing SSH, Kubernetes and registry credentials and only reads.

```bash
go install github.com/adegoodyer/save-my-mornings/cmd/smm@latest

smm config init                              # choose the systems to check
smm doctor                                   # confirm everything is reachable
smm check                                    # every day: what's new that affects them
smm status                                   # what still needs you
smm explain CVE-2021-44228 ssh:web1 nginx:1.29   # one CVE, on anything
```

## Limits
- **reports only**: it never changes a system
- **published vulnerabilities only**: it can't detect an attack that uses an unknown one
- **new vulnerabilities only**: scanners such as Trivy and Grype cover the existing backlog
- **visible systems only**: anything without a collector or a package list isn't covered, which `smm status` shows

## Documentation
| Document | Contents |
| --- | --- |
| [Requirements](docs/01-requirements.md) | what it must do, how well and what's out of scope |
| [Design](docs/02-design.md) | components, how verdicts are made, security, decisions |
| [Acceptance tests](docs/03-user-acceptance-tests.md) | the definition of done for each phase |
| [Roadmap](docs/04-roadmap.md) | what is built and in what order |
| [Measurements](docs/measurements.md) | how many vulnerabilities there are, how soon exploits show |
| [Walkthrough](docs/walkthrough.md) | one example vulnerability, from publication to fix |
| [How Claude is used](docs/claude.md) | what is sent, what is returned, how it's checked |
| [Configuration](docs/configuration.md) | settings and defaults |
| [Development](DEVELOPMENT.md) | code layout, tasks, releases |
| [Security policy](SECURITY.md) | reporting a vulnerability |
| [Changelog](CHANGELOG.md) | changes in each release |

## Contributing
Comments on the design and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence
[MIT](LICENSE). Not affiliated with Anthropic.
