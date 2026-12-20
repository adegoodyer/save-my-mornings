# save-my-mornings

**Automated exploit triage for repositories, container images, Linux servers and Kubernetes clusters.**

[![Status: in development](https://img.shields.io/badge/status-in%20development-orange.svg)](docs/04-roadmap.md)
[![CI](https://github.com/adegoodyer/save-my-mornings/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/adegoodyer/save-my-mornings/actions/workflows/ci.yml)
[![Vulnerabilities](https://github.com/adegoodyer/save-my-mornings/actions/workflows/vulnerabilities.yml/badge.svg?branch=master)](https://github.com/adegoodyer/save-my-mornings/actions/workflows/vulnerabilities.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/adegoodyer/save-my-mornings)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/adegoodyer/save-my-mornings.svg)](https://pkg.go.dev/github.com/adegoodyer/save-my-mornings)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`smm` tells you whether a newly published vulnerability affects anything you run. It compares each one with your software, investigates those that match and gives you a verdict for every system, along with the evidence behind it and a recommended fix. It's for anyone who looks after servers, clusters or applications and has to work out which security news matters to them.

> [!IMPORTANT]
> This project is in early development. The local command-line tool works but there's no release to download yet, so you have to install it with Go. The server and the collectors are still planned, so anything below about them describes how they'll work. The [roadmap](docs/04-roadmap.md) shows the progress.

- [The Problem](#the-problem)
- [The Solution](#the-solution)
- [Architecture](#architecture)
- [Workflows](#workflows)
- [Commands](#commands)
- [Installation](#installation)
  - [Installing smm](#installing-smm)
  - [Installing the Claude Code Plugin](#installing-the-claude-code-plugin)
  - [Which Claude Account It Uses](#which-claude-account-it-uses)
- [Limits](#limits)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Licence](#licence)

## The Problem
Every published vulnerability gets a CVE number, which is a unique ID that lets everyone refer to the same one. About 700 of these are published each day and somebody has to work out which ones matter. That used to be something you could plan over days or weeks but attackers now use AI to find and exploit vulnerabilities, so it may need doing within hours.

- **Speed**: in the first half of 2026, 23% of known exploited vulnerabilities were attacked on or before the day their CVE was published ([VulnCheck](https://www.vulncheck.com/blog/state-of-exploitation-1h-2026))
- **Volume**: in one real setup, about 33 of each day's CVEs named something it ran ([measurements](docs/measurements.md#matching))
- **Signal**: half of the CVEs that turned out to be exploited showed no public sign of it on the first day and a fifth weren't rated high or critical, so you can't rely on either to tell you what to look at first
- **Toil**: each one needs the same manual work, which grows with every system you add

Version scanners help but a version number often isn't enough to tell you whether you're at risk. For example, Linux distributions often add security fixes to older versions and some vulnerabilities only matter when a particular setting is turned on.

## The Solution
`smm` does the investigation for you and leaves the fix in your hands. This diagram compares dealing with a vulnerability by hand with using `smm`:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/triage-dark.svg">
  <img alt="By hand, each vulnerability means reading the advisory, finding where it runs, checking versions and settings, deciding, then fixing. With smm the first four are automated" src="docs/images/triage-light.svg">
</picture>

It uses Claude, Anthropic's AI model, to research vulnerabilities and weigh up the evidence much faster than a person could. You can use the Claude plan you already have, so [there's no need for an API key or credits](#which-claude-account-it-uses). Claude is only used where judgement is needed. Anything that can be done reliably in ordinary code is done that way, including checking Claude's answers. These are the steps it goes through:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img alt="Collect what you run, match new CVEs by name, investigate, assess, check the answer, tell you" src="docs/images/how-it-works-light.svg">
</picture>

Each system ends up with one of three verdicts:

| Verdict | Meaning |
| --- | --- |
| **affected** | the vulnerable software is present and hasn't been fixed |
| **not affected** | there is evidence that the system is safe |
| **not sure** | there isn't enough evidence either way, so `smm` says what's missing and offers to check it where it can |

A system is never reported as safe just because nothing was found.

## Architecture
You can use `smm` by itself from your own machine, where the command-line tool does everything in one go. For continuous monitoring, the plan is to split the same work between a server and a set of collectors:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="Collectors report facts to the server. The investigator builds case files from public sources. The assessor compares the two. The server alerts Slack and answers the CLI" src="docs/images/architecture-light.svg">
</picture>

| Component | Purpose | Installed with |
| --- | --- | --- |
| **Collectors** | report what each system runs | `.deb`, `.rpm`, container or Helm chart |
| **Investigator** | researches each vulnerability and writes a case file with its exploits, conditions, fixes and workarounds | the server's Helm chart |
| **Assessor** | compares a case file with a system and gives a verdict | the server's Helm chart |
| **Server** | connects the other parts, keeps the records and sends alerts | Helm chart |
| **CLI** | does all of this from your machine or shows you the server's results | Go or a release archive |

The split also keeps your systems safe:

- the investigator reads the internet but is never told what you run, while the assessor sees one system's details but has no internet access or tools. A malicious web page can't reach your systems through either of them
- collectors connect out to the server, so they don't need any ports opened or passwords shared
- collectors can only run a fixed set of read-only checks, so nobody can use them to run commands

Alerts are sent as soon as a system is affected, without waiting for an exploit to be confirmed.

## Workflows
There are three ways to use `smm`, depending on whether you want to check for anything new, look into one vulnerability or be told when something needs your attention. The third needs the server, so it isn't available yet.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/workflows-dark.svg">
  <img alt="Three workflows: a daily check with smm check and smm status, investigating one CVE with smm explain, continuous monitoring where the server alerts Slack" src="docs/images/workflows-light.svg">
</picture>

For a daily check, `smm check` looks for vulnerabilities published since the last one and shows what's new. `smm status` then lists everything that still needs you, including anything left from earlier days. It only reads the saved results, so it answers straight away and you can run it as often as you like. If you've set up the check to [run every morning](docs/configuration.md#running-a-check-every-morning), `smm status` is the only command you need to run yourself.

This is what it looks like to check a single vulnerability on three systems:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/explain-dark.svg">
  <img alt="smm explain CVE-2026-109618: the shop is affected, the blog is not sure, the monitor is not affected. It offers to check the blog's PHP version" src="docs/images/explain-light.svg">
</picture>

The shop needs upgrading and the monitor doesn't have PHP, so there's nothing to do there. `smm` can't tell which PHP version the blog uses, so it offers to look inside the blog's container image to find out.

The [walkthrough](docs/walkthrough.md) explains the whole process step by step, following one vulnerability from the day it's published until it's fixed.

## Commands
Run `smm <command> --help` for the options each one takes.

| Command | Purpose |
| --- | --- |
| **Checking for vulnerabilities** | |
| `smm status` | show the current verdicts and anything you need to act on |
| `smm check` | look for new vulnerabilities that affect your systems |
| `smm explain <CVE>` | assess one CVE and show the evidence |
| `smm history [CVE]` | show past vulnerabilities and how they were resolved |
| `smm mute <CVE>` | hide something you've dealt with. It comes back if a fix is released, the risk increases or the date you set is reached |
| **Setup** | |
| `smm config` | view and change settings |
| `smm doctor` | diagnose configuration and access problems |
| `smm sources` | choose which GitHub projects to follow, because many of their advisories never get a CVE number |
| **Planned** | |
| `smm login <server>` | connect the CLI to a server |
| `smm upload <file>` | send the server a list of the packages in an application, known as an SBOM |
| `smm server` | run the server and manage collectors |
| `smm collector` | report on the system it runs on to a server |

## Installation
There are two parts to install. `smm` itself is the command-line tool that does all the work. The plugin for Claude Code is optional and lets you ask questions about what `smm` has found.

### Installing smm
There's no release yet but you can install the current version with Go. You'll need:

- [Go](https://go.dev/doc/install)
- [Claude Code](https://code.claude.com/docs), logged in to your Claude plan, because `smm` uses it to talk to Claude. You [don't need an API key](#which-claude-account-it-uses)
- [Syft](https://github.com/anchore/syft), if you want to check container images or repositories
- `kubectl`, if you want to check Kubernetes clusters

`smm` uses the SSH, Kubernetes and registry logins already set up on your machine. It only reads from your systems and never changes them.

Install it, then choose which systems to check and confirm that it can reach them:

```bash
go install github.com/adegoodyer/save-my-mornings/cmd/smm@latest

smm config init    # asks which systems to check
smm doctor         # confirms that everything can be reached
```

After that, look for new vulnerabilities each day and see what still needs your attention:

```bash
smm check
smm status
```

You can also check one vulnerability at any time. This example looks for Log4Shell on a server called `web1` over SSH and in the `nginx:1.29` container image, neither of which has to be in your settings:

```bash
smm explain CVE-2021-44228 ssh:web1 nginx:1.29
```

The [configuration](docs/configuration.md) page covers the settings and how to run the check automatically every morning.

### Installing the Claude Code Plugin
A plugin is an add-on for [Claude Code](https://code.claude.com/docs), Anthropic's coding assistant. It teaches Claude Code how to do something it couldn't do by itself. Without this one, Claude knows about vulnerabilities in general but has no idea which of them affect you. With it, Claude can look up what `smm` has found on your systems and answer from that.

This means you can ask about your own infrastructure in plain English, in the same place as you do your other work, instead of running commands and reading through the output. For example:

- Which CVEs affect my infrastructure?
- Are any of my systems vulnerable to a known exploit?
- Which vulnerabilities need fixing first and which have no fix yet?
- Is anything that's open to the internet vulnerable?
- Why is nginx on the shop marked urgent?
- I read about CVE-2021-44228. Does it affect us?

You can also carry on from the answer, such as by asking Claude to help you with the upgrade it recommends.

The plugin needs `smm` to be installed and to have run at least one check, because it only reads the results. To install it, type this into Claude Code:

```
/plugin install smm --marketplace adegoodyer/save-my-mornings
```

You can do the same from a terminal:

```bash
claude plugin marketplace add adegoodyer/save-my-mornings
claude plugin install smm@save-my-mornings
```

Then start a new Claude Code session and ask one of the questions above. It asks for your permission the first time. The plugin contains a single set of instructions and nothing that runs by itself. It can read what `smm` has found without asking you each time, but starting a new check or changing anything still needs your permission. [How Claude is used](docs/claude.md#asking-questions-in-chat) explains this in more detail.

### Which Claude Account It Uses
`smm` asks Claude its questions through Claude Code, using the account you're already logged in to there. It works with a Pro, Max, Ultra, Team or Enterprise plan. What it uses counts towards the normal limits of your plan, in the same way as using Claude Code yourself, so there's no API key to create and no credits to buy. If you reach your plan's limits, `smm` lists what it couldn't assess and continues with it in a later check. The exception is if you've turned on extra paid usage for your Claude account, which it would then use.

How much it uses depends on how many systems you have and what's been published. With one Kubernetes cluster, a server and a laptop, the first check asked 364 questions and a normal morning takes between 0 and 60. Each check tells you how many it asked and you can [set a limit](docs/configuration.md#settings) if you need one.

If you'd rather pay for what you use, Claude Code also accepts an API key from the [Claude Console](https://platform.claude.com) in the `ANTHROPIC_API_KEY` environment variable. It can use Claude through Amazon Bedrock, Google Cloud and Microsoft Foundry too. `smm` uses whatever Claude Code is set up with, but so far it has only been tested with a plan.

> [!WARNING]
> If `ANTHROPIC_API_KEY` is set when you run `smm`, Claude Code uses that key and you're charged for it, even if you're logged in to a plan. To use your plan, run `unset ANTHROPIC_API_KEY` first. The [Claude Code documentation](https://code.claude.com/docs/en/authentication) explains the order in which it chooses an account.

## Limits
- **It only reports**: `smm` never changes a system, so applying the fix is up to you
- **It only knows about published vulnerabilities**: it can't detect an attack that uses one nobody has reported yet
- **It looks for new vulnerabilities**: use a scanner such as Trivy or Grype to find older ones you already have
- **It only covers what it can see**: a system that isn't in your settings isn't checked. With a server, the same goes for anything without a collector or a package list

## Documentation
| Document | Contents |
| --- | --- |
| [Requirements](docs/01-requirements.md) | what it must do, how well and what's out of scope |
| [Design](docs/02-design.md) | components, how verdicts are made, security, decisions |
| [Acceptance tests](docs/03-user-acceptance-tests.md) | the definition of done for each phase |
| [Roadmap](docs/04-roadmap.md) | what is built and in what order |
| [Measurements](docs/measurements.md) | the numbers behind the design and how accurate the verdicts are |
| [Walkthrough](docs/walkthrough.md) | start here: one example vulnerability explained step by step |
| [How Claude is used](docs/claude.md) | what is sent, what is returned, how it's checked |
| [Configuration](docs/configuration.md) | choosing your systems, changing settings and running a check every morning |
| [Development](DEVELOPMENT.md) | code layout, tasks, releases |
| [Security policy](SECURITY.md) | reporting a vulnerability |
| [Changelog](CHANGELOG.md) | changes in each release |

## Contributing
Comments on the design and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence
[MIT](LICENSE). Not affiliated with Anthropic.
