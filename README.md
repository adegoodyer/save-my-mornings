# save-my-mornings

**Find out whether last night's exploit is your problem, before you've had your coffee.**

[![Status: design](https://img.shields.io/badge/status-design-orange.svg)](docs/design.md#roadmap)
[![Last commit](https://img.shields.io/github/last-commit/adegoodyer/save-my-mornings)](https://github.com/adegoodyer/save-my-mornings/commits)
[![Issues](https://img.shields.io/github/issues/adegoodyer/save-my-mornings)](https://github.com/adegoodyer/save-my-mornings/issues)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`smm` watches for new exploits, compares them with what you run, and uses Claude to work out whether you're affected. It covers repos, container images, Linux hosts and Kubernetes clusters.

> [!IMPORTANT]
> Nothing to install yet: the design is written and the code isn't. Commands and output below show the plan. [Comments on the design](https://github.com/adegoodyer/save-my-mornings/issues) are welcome.

![smm explain CVE-2026-109618: an image is affected, a repo is unknown, a host is not affected, and a command is shown that would settle the unknown one](docs/images/explain.svg)

- [Why](#why)
- [How It Works](#how-it-works)
- [What It Won't Do](#what-it-wont-do)
- [Docs](#docs)
- [Contributing](#contributing)
- [Licence](#licence)

## Why
- exploits now appear within hours of a vulnerability being published, sometimes before
- the news is public quickly; knowing whether it matters to you is the slow part
- scanners match version numbers. The real answer is often elsewhere: a package changelog, a loaded kernel module, whether anything can reach the service

## How It Works
![smm scan records what you run; smm watch matches new exploits against it, asks Claude, checks the answer and tells you only when you need to act](docs/images/how-it-works.svg)

1. **`smm scan`** records what you run. Run it wherever you already have access: a laptop, CI, a cluster
2. **`smm watch`** checks for new exploits every hour, and drops what you don't run
3. **Claude** judges what's left from the evidence `smm` collected, through your own Claude Code login
4. **`smm` checks the answer**: every claim has to quote its evidence
5. **you hear about it only when there's something to do**

Every verdict is one of:

| Verdict          | Means                                                      |
| ---------------- | ---------------------------------------------------------- |
| **affected**     | you run it, and it isn't fixed                             |
| **not affected** | there is evidence for it, and you can see it               |
| **unknown**      | not enough to say, with a command to run that would settle it |

See it step by step in the [walkthrough](docs/walkthrough.md).

## What It Won't Do
- **change anything**: it reports, you decide
- **call something safe because it found nothing**: that's "unknown"
- **store your cluster, cloud or Claude logins**: it uses the ones already on your machine
- **replace patching or hardening**: some attacks start before anything is published

## Docs
| Doc | What's in it |
| --- | --- |
| [Design](docs/design.md) | commands, targets, profiles, sources, alerts, decisions and roadmap |
| [Walkthrough](docs/walkthrough.md) | one invented exploit, from announcement to fix |
| [How Claude is used](docs/claude.md) | what is sent, what comes back, how it's checked, with real examples |
| [Security policy](SECURITY.md) | reporting a vulnerability, and what counts as one |
| [Changelog](CHANGELOG.md) | what changed |

## Contributing
Ideas and design comments are the most useful thing right now: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence
[MIT](LICENSE). Not made by or connected with Anthropic.
