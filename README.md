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
- [Adding Systems](#adding-systems)
  - [The Machine You're Using](#the-machine-youre-using)
  - [A Linux Server](#a-linux-server)
  - [A Kubernetes Cluster](#a-kubernetes-cluster)
  - [A Repository](#a-repository)
  - [A Container Image](#a-container-image)
  - [Checking What You've Added](#checking-what-youve-added)
- [Workflows](#workflows)
  - [Every Day](#every-day)
  - [After Fixing Something](#after-fixing-something)
  - [When There's No Fix Yet](#when-theres-no-fix-yet)
  - [When You Read About a Vulnerability](#when-you-read-about-a-vulnerability)
  - [Asking in Claude Code](#asking-in-claude-code)
  - [Continuous Monitoring With a Server](#continuous-monitoring-with-a-server)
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
| **inconclusive** | there isn't enough evidence either way, so `smm` says what's missing and offers to check it where it can |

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

## Adding Systems
A system is anything you want `smm` to check. Before your first check, tell it which systems you look after. The easiest way is to let it ask you:

```bash
smm config init
```

You can also add systems one at a time. Each command has two parts after `smm config add`. The first is a name you choose, which is how the system appears in what `smm` prints. The second says where the system is, in one of the five ways below.

### The Machine You're Using
Use the word `local`. It isn't a host name: it always means the machine that runs `smm`.

```bash
smm config add my-desktop local
```

### A Linux Server
Use `ssh:` followed by the name you'd type after `ssh` to log in. If you normally run `ssh web1` because your `~/.ssh/config` has an entry like this one:

```text
Host web1
    HostName web1.example.com
    User deploy
    IdentityFile ~/.ssh/id_ed25519
```

then add it with the same name:

```bash
smm config add web-server ssh:web1
```

Without an entry in `~/.ssh/config` you can give the user and address instead, such as `ssh:deploy@203.0.113.10`. `smm` logs in with your existing SSH key and only runs commands that read. A key that needs a password won't work for a check that runs by itself every morning.

### A Kubernetes Cluster
Use `k8s:` followed by the name of the cluster's context in your kubeconfig, which is the file `kubectl` reads to know how to reach each cluster. This command lists them:

```text
$ kubectl config get-contexts
CURRENT   NAME              CLUSTER           AUTHINFO
*         admin@homelab     homelab           admin@homelab
          prod-eu-west-1    prod-eu-west-1    ci-reader
```

The `NAME` column is what you need:

```bash
smm config add production k8s:prod-eu-west-1
```

`smm` reads the cluster with the access that context already has, so a context that can only read is enough. To see what's inside each container it also needs [Trivy Operator](https://aquasecurity.github.io/trivy-operator) in the cluster, which keeps a list of the software in every image.

### A Repository
Use the folder that holds the source code you've cloned:

```bash
smm config add online-shop ~/code/online-shop
```

`smm` uses [Syft](https://github.com/anchore/syft) to read the lockfiles in it, such as `package-lock.json`, `go.sum` or `poetry.lock`, along with any Dockerfiles. A repository shows what the code asks for but not what's running, so check the image that you build from it as well.

### A Container Image
Use the image's full name and tag, exactly as you'd give it to `docker pull`. The first part of the name says which registry the image is in. These are examples for four common ones:

| Registry | Example |
| --- | --- |
| Docker Hub | `smm config add proxy nginx:1.27.3` |
| GitHub | `smm config add shop-api ghcr.io/acme/shop-api:2.4.1` |
| Amazon ECR | `smm config add billing 123456789012.dkr.ecr.eu-west-2.amazonaws.com/billing:3.0.2` |
| Harbor | `smm config add payments harbor.example.com/acme/payments:1.8.0` |

Docker Hub doesn't need its address. `nginx:1.27.3` is one of its official images and an image that belongs to someone else has their name in front, such as `acme/shop-api:2.4.1`. An ECR address contains your AWS account ID and region, while a Harbor address is your own server followed by the project the image is in.

Public images need no login. For a private image, `smm` uses the login that Docker already has, so whatever lets you run `docker pull` on the image works for `smm` too:

- **Docker Hub:** `docker login`
- **GitHub:** `docker login ghcr.io`, with your GitHub user name and a token that can read packages
- **Amazon ECR:** `aws ecr get-login-password --region eu-west-2 | docker login --username AWS --password-stdin 123456789012.dkr.ecr.eu-west-2.amazonaws.com`. That login runs out after 12 hours, so for the check that runs every morning, install the [Amazon ECR credential helper](https://github.com/awslabs/amazon-ecr-credential-helper) instead, which logs in whenever it's needed
- **Harbor:** `docker login harbor.example.com`, preferably with a robot account that can only pull

Use the exact tag that you run, because a tag such as `latest` changes over time.

### Checking What You've Added
`smm config add` doesn't print anything when it works. To see your systems, use `smm config list`, which shows them followed by every setting:

```text
$ smm config list
Profile default, from ~/.config/smm/config.yaml

my-desktop           this machine
web-server           machine web1
production           cluster prod-eu-west-1
online-shop          repo ~/code/online-shop
proxy                image nginx:1.27.3
shop-api             image ghcr.io/acme/shop-api:2.4.1
billing              image 123456789012.dkr.ecr.eu-west-2.amazonaws.com/billing:3.0.2
payments             image harbor.example.com/acme/payments:1.8.0
...
```

Then run `smm doctor`, which checks that `smm` can log in to your servers and clusters and says how to fix anything that doesn't work. Images are only downloaded during a check, so a mistake in an image's name shows up then. To stop checking a system, use `smm config remove` with its name, such as `smm config remove proxy`. The [configuration](docs/configuration.md) page explains how to edit the settings file by hand and how to keep work and personal systems apart.

## Workflows
These are the usual ways to use `smm`. The first is the one to do every day and the others are for when something comes up. They assume that you've [installed `smm`](#installing-smm) and [added your systems](#adding-systems). The samples below are real output from a test setup with three systems: a PHP image called `shop`, a WordPress image called `blog` and a Node.js repository called `mailer`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/workflows-dark.svg">
  <img alt="Five workflows: a daily check with smm check and smm status, confirming a fix with smm explain, hiding something with no fix yet with smm mute, looking up one CVE with smm explain and a server that checks every hour and sends Slack alerts, read with smm status -p server" src="docs/images/workflows-light.svg">
</picture>

### Every Day
Look for vulnerabilities published since the last check, then see everything that needs you:

```text
$ smm check
· reading 3 systems and what came out since 18 December, 21:17
· 30 CVEs may affect something here
· 25 of 30 done
new: 0 urgent, 1 soon

?  curl  inconclusive
   shop
   2 CVEs: CVE-2026-111950, CVE-2026-125701
   The installed curl 7.74.0 predates 8.12.0, where the flaw was introduced, and Debian marks
   bookworm not-affected for the same reason. However, the only sources are research notes, and
   none covers bullseye, so not_affected isn't proven.

·  27 more can wait: smm status --all
Gap: mailer: Dockerfile builds on node:20.10 and a repository doesn't show what's in that. To find out, check the image that it builds

Checked 3 of 3 systems against 613 CVEs since 18 December. It asked Claude 49 questions
This was the first. To look further back: smm check --since 14d
```

The lines starting with `·` show its progress. This was the first check, so it looked back two days and asked Claude 49 questions. Later checks only cover what's come out since. It found one entry that needs looking at soon and 27 that can wait. The verdict on curl is inconclusive because the only sources saying that this old version is safe are research notes, which aren't enough to prove it.

Then see everything that still needs you:

```text
$ smm status
0 urgent, 1 soon

?  curl  inconclusive
   shop
   2 CVEs: CVE-2026-111950, CVE-2026-125701
   The installed curl 7.74.0 predates 8.12.0, where the flaw was introduced, and Debian marks
   bookworm not-affected for the same reason. However, the only sources are research notes, and
   none covers bullseye, so not_affected isn't proven.

·  27 more can wait: smm status --all
Gap: mailer: Dockerfile builds on node:20.10 and a repository doesn't show what's in that. To find out, check the image that it builds

Checked just now: 3 of 3 systems
```

`smm check` shows what's new and can take a few minutes. `smm status` lists everything that's still open, including anything left from earlier days, with the most urgent first and a suggested fix for each. It only reads the saved results, so it answers straight away.

If you've set up the check to [run by itself every morning](docs/configuration.md#running-a-check-every-morning), `smm status` is the only command you need each day. It warns you if the last check is out of date.

To see why something is on the list, ask for the evidence:

```text
$ smm explain CVE-2021-23337 mailer --evidence
· reading 1 system and what's known about CVE-2021-23337
· learning what 1 new package might be called. This is only done once
· searching the web
· assessing 1 different system
CVE-2021-23337: Command Injection
Published 2021-02-15. Exploit likely
  a repo on GitHub says it has an exploit. Nobody has checked it (GitHub, 2026-12-20) https://github.com/khayashi4337/lodash.template-fixed
  a test that tries the exploit is in nuclei-templates (Nuclei templates, 2026-12-20) https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2021/CVE-2021-23337.yaml
  Exploit MaturitySnyk has a proof-of-concept or detailed explanation of how to exploit this vulnerability. (security.snyk.io, 2026-12-20) https://security.snyk.io/vuln/SNYK-JS-LODASH-1040724
  var _ = require('lodash'); _.template('', { variable: '){console.log(process.env)}; with(obj' })() (security.snyk.io, 2026-12-20) https://security.snyk.io/vuln/SNYK-JS-LODASH-1040724

✗  mailer  affected, urgent
   The lockfile pins lodash 4.17.20, which is below the fixed version 4.17.21, and no fix was
   found. Nothing shows the app doesn't call _.template, and the repo files don't show what is
   deployed.
   Fix: Upgrade lodash to 4.17.21 or later, then regenerate package-lock.json and rebuild the image.
   · package: “lodash 4.17.20 (npm, in package-lock.json)”
   · cve-record (vendor): “Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template
   function.”

Checked 1 of 1 systems
Gap: mailer: Dockerfile builds on node:20.10 and a repository doesn't show what's in that. To find out, check the image that it builds
```

The first part says what's known about attacks on the vulnerability. Below it is the verdict for each system, with the reason and the fix. The lines starting with `·` are the evidence behind the verdict, quoted word for word. The gap at the end means that `smm` can't see inside the image the repository builds on, so it isn't covered by this verdict.

If you've been away, run the same two commands. `smm check` continues from where it stopped, up to 60 days back.

### After Fixing Something
Once you've upgraded or changed a setting, check that it worked and then update the list:

```text
$ smm explain CVE-2021-23337 mailer
· reading 1 system and what's known about CVE-2021-23337
· searching the web
· assessing 1 different system
CVE-2021-23337: Command Injection
Published 2021-02-15. Exploit likely

✓  mailer  not affected
   The lockfile has lodash 4.17.21, which is the fixed version according to the CVE record and the
   GitHub advisory. The affected range is versions before 4.17.21.

Checked 1 of 1 systems
Gap: mailer: Dockerfile builds on node:20.10 and a repository doesn't show what's in that. To find out, check the image that it builds
```

This is the same repository as above, after upgrading lodash to 4.17.21. Then update the list:

```bash
smm check
smm status
```

`smm explain` looks at your systems as they are now and should say **not affected**. It doesn't change the saved results, so `smm check` is what takes the entry off the list. `smm history` shows when each one was found and how its verdict changed:

```text
$ smm history CVE-2026-125701
CVE-2026-125701: HTTP/2 proxy CONNECT leaks auth to HTTP/3 origin

2026-12-19        published
2026-12-20 21:18  not affected  blog
                  Debian security tracker says curl isn't affected in debian 12.
2026-12-20 21:18  inconclusive  shop
                  The system has curl 7.74.0, and the affected range starts at 8.21.0, so it looks
                  unaffected. The only source saying the code came in with 8.21.0 is the Debian
                  tracker entry, which is labelled research and doesn't cover bullseye, so I can't
                  confirm it.
```

A new container image in a cluster may show as "not checked" for a few minutes, until the cluster has listed what's inside it.

### When There's No Fix Yet
Sometimes the fix hasn't been released or it can't be applied yet. If you've lowered the risk in another way, such as by turning off the faulty feature, you can hide the entry and say why:

```text
$ smm mute CVE-2026-125701 --reason "no HTTP/3 here"
✓  curl on shop: CVE-2026-125701
Muted until 20 March 2027, unless a fix comes out or it gets worse
```

It comes back by itself when a fix is released, when the risk increases or after 90 days. Use `--for 14d` to choose a shorter time. To see what's hidden or to show it again:

```text
$ smm status --all
...
·  Muted: curl on shop until 20 March 2027: CVE-2026-125701. no HTTP/3 here

$ smm unmute CVE-2026-125701
It's shown again. To see it: smm status
```

### When You Read About a Vulnerability
Ask about any CVE or GitHub advisory, however old it is. Without a system, `smm` checks all of yours:

```bash
smm explain CVE-2026-109618
```

This is what it looks like on three systems:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/explain-dark.svg">
  <img alt="smm explain CVE-2026-109618: the shop is affected, the blog is inconclusive, the monitor is not affected. It offers to check the blog's PHP version" src="docs/images/explain-light.svg">
</picture>

The shop needs upgrading and the monitor doesn't have PHP, so there's nothing to do there. `smm` can't tell which PHP version the blog uses, so it offers to look inside the blog's container image to find out.

You can also name a system that isn't in your settings, such as a server, an image or a folder:

```bash
smm explain CVE-2026-109618 ssh:web1 php:8.2-fpm ./my-app
```

### Asking in Claude Code
With [the plugin](#installing-the-claude-code-plugin) you can ask about the results in plain English instead, such as "which vulnerabilities should I fix first?" or "why is nginx marked urgent?".

### Continuous Monitoring With a Server
Once you run the [server](docs/configuration.md#server-settings) with collectors on your machines, it checks them every hour by itself and sends a Slack message when you need to do something. Urgent problems come straight away, while anything that can wait a little comes in one message each morning. The configuration page explains how to [run a collector](docs/configuration.md#running-a-collector) and how to [set up Slack](docs/configuration.md#alerts-in-slack).

To read and change what the server found, connect a profile to it with `smm login`. The samples below come from a test server with one collector, a Debian 13 container called `web-server` with curl, sudo, vim and OpenSSL installed. Your other profiles keep checking from your machine. So add a profile for the server to your settings file with no systems of its own, then log it in. It asks for the server's API token without showing it:

```text
$ smm login https://smm.example.com -p server
Logged in to https://smm.example.com. The server profile now reads from it: smm status -p server
```

The same commands as before then work on what the server knows when you add `-p server`. `smm status` shows what needs you:

```text
$ smm status -p server --all
✓  Nothing needs you

✗  apparmor  affected
   web-server
   CVE-2026-156668: AppArmor libapparmor before 6.0.0-alpha3 writes one byte past a heap buffer in
   aa_query_link_path_len() (off-by-one)
   libapparmor1 4.1.0-1 is inside the affected range, and the vendor says the fix isn't backported
   to 4.x. No Debian fix was found. Exploitation is local and needs a program that calls
   aa_query_link_path_len().
   Fix: Watch for a Debian security update of the apparmor source package and install it when released.
   Until then, limit local access.

✗  openssl  affected
   web-server
   CVE-2026-120664: Quadratic RFC 3779 Path Validation Cost on Non-Canonical IPAddrBlocks
   Extensions
   Debian 13 libssl3t64 3.5.10-1~deb13u1 is in the affected range (below 3.5.11), and Debian lists
   it as affected with no fix yet. Exploitation also needs an application whose verify callback
   accepts all errors, and the impact is only CPU denial of service.
   Fix: Update openssl and libssl3t64 when Debian releases a fixed version (3.5.11 or later). None is
   available yet.

Checked just now: 1 of 1 systems
```

Neither entry needs you yet, so the plain `smm status -p server` only says "Nothing needs you". `--all` shows them, with the reason and the fix as usual. The server would have sent neither to Slack, because both can wait.

`smm explain` runs on the server, which builds a case file and asks the collectors anything it needs, so it takes a minute or two:

```text
$ smm explain CVE-2026-120664 -p server
· asking https://smm.example.com, which can take a few minutes
CVE-2026-120664: Quadratic RFC 3779 Path Validation Cost on Non-Canonical IPAddrBlocks Extensions
Published 2026-12-22. No exploit known

✗  web-server  affected
   Debian's libssl3t64 3.5.10 is in the affected range (3.5.0 up to, not including 3.5.11). Debian
   lists it as affected with no fix yet. Whether an application uses a verify callback that accepts
   all errors, which the bug needs, isn't known, so no condition is ruled out.
   Fix: No Debian fix yet (postponed). Update openssl and libssl3t64 to 3.5.11 or a Debian build with
   the fix when it is released. Until then, make sure no application's verify callback accepts all
   errors.

Checked 1 of 1 systems
Gap: web-server: the kernel's list of modules couldn't be read, so only loaded ones are known
```

`smm mute` changes what the server alerts on, so a muted entry also stops its Slack messages until it changes:

```text
$ smm mute openssl -p server --for 14d --reason "waiting for Debian's update"
✓  openssl on web-server: CVE-2026-120664
Muted until 6 January 2027, unless a fix comes out or it gets worse
```

`smm history` shows what the server decided and when:

```text
$ smm history CVE-2026-120664 -p server
CVE-2026-120664: Quadratic RFC 3779 Path Validation Cost on Non-Canonical IPAddrBlocks Extensions

2026-12-22        published
2026-12-23 14:27  affected  web-server
                  Debian 13 libssl3t64 3.5.10-1~deb13u1 is in the affected range (below 3.5.11),
                  and Debian lists it as affected with no fix yet. Exploitation also needs an
                  application whose verify callback accepts all errors, and the impact is only CPU
                  denial of service.
```

To check that Slack messages arrive, `smm server test-alert` sends a message headed "smm: a test message" to the channel. `smm server collectors` lists the machines that report and when each was last heard from.

The [walkthrough](docs/walkthrough.md) explains what happens behind these commands, following one vulnerability from the day it's published until it's fixed.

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
| `smm server` | run as the server in a Kubernetes cluster, from the [Helm chart](charts/smm). So far it reads the CVE list every hour and answers a health check and an API. Its investigator and assessor test themselves daily |
| `smm server invite <name>` | make a code that lets one collector join the server, with `smm server collectors` and `smm server remove` to manage them |
| `smm collector join <server> <code>` | join a server, with `smm collector check` to see that its key works |
| `smm collector run` | report what the machine runs to the server and answer its questions about settings, until stopped. The [configuration](docs/configuration.md#running-a-collector) page shows how to run it as a service |
| `smm server test-alert` | send a test message to the Slack channel that the server's alerts go to |
| `smm login <server>` | make a profile read from a server, so that `status`, `history`, `explain`, `mute` and `unmute` use what its collectors report. `smm logout` undoes it. The [configuration](docs/configuration.md#reading-results-from-the-server) page explains |
| `smm server status` | show what needs you on the systems the server checks, the same way as `smm status`, plus how many questions the server has asked Claude |
| **Planned** | |
| `smm login <server>` | connect the CLI to a server |
| `smm upload <file>` | send the server a list of the packages in an application, known as an SBOM, from somewhere a collector can't run such as CI. The [configuration](docs/configuration.md#sending-a-package-list-from-ci) page shows how |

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

The [workflows](#workflows) show what to do each day, after a fix and when there's no fix yet. The [configuration](docs/configuration.md) page covers the settings and how to run the check automatically every morning.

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
`smm` asks Claude its questions through Claude Code, using the account you're already logged in to there. It works with a Pro, Max, Ultra, Team or Enterprise plan. Pro, Max and Ultra come under [Anthropic's Consumer Terms](https://www.anthropic.com/legal/consumer-terms), which are meant for personal use and in the UK rule out business use. For your employer's systems, use a Team or Enterprise plan or an API key. What it uses counts towards the normal limits of your plan, in the same way as using Claude Code yourself, so there's no API key to create and no credits to buy. If you reach your plan's limits, `smm` lists what it couldn't assess and continues with it in a later check. The exception is if you've turned on extra paid usage for your Claude account, which it would then use.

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
| [Decision records](docs/adr/README.md) | why `smm` is built the way it is, one record for each decision that had a real alternative |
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
