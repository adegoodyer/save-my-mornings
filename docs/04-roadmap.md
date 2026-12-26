# Roadmap
- [Roadmap](#roadmap)
  - [About This Roadmap](#about-this-roadmap)
  - [Phase 0 - Setup](#phase-0---setup)
  - [Phase 1 - Local CLI](#phase-1---local-cli)
  - [Phase 2 - Server and Collectors](#phase-2---server-and-collectors)
  - [Phase 3 - Cluster Collectors](#phase-3---cluster-collectors)
  - [Later](#later)

## About This Roadmap
`smm`, short for save-my-mornings, is a command-line tool that finds out whether newly published security vulnerabilities affect the repositories, container images, servers and Kubernetes clusters you look after. This page shows what has been built, what comes next and why it's in that order. It's for anyone who wants to know what `smm` can do today and for anyone working on it.

The work is split into phases and each one is useful by itself:

| Phase | What you get | Release | Progress |
| --- | --- | --- | --- |
| [0](#phase-0---setup) | the project itself: documentation, automated checks and a way to publish releases | - | finished |
| [1](#phase-1---local-cli) | the `smm` command on your own machine, which checks your systems when you run it | 1.0 | built and being tried out every day before release |
| [2](#phase-2---server-and-collectors) | a server that checks all the time and sends alerts to Slack | 1.1 | finished and signed off, not released yet |
| [3](#phase-3---cluster-collectors) | collectors that run inside Kubernetes clusters | 1.2 | built and in use, with one more fix and a month of use still to come |

The command-line tool comes first because it's the quickest way to find out whether the verdicts can be trusted. A server that sends bad verdicts automatically would be worse than no server at all. What's left of the plan may change depending on what daily use shows.

In the tables below, a tick comes with the date when a step was finished and ⬜ means that it isn't finished yet. Steps are numbered in the order they were planned, so a later one is sometimes finished first. A phase is done when its [acceptance tests](03-user-acceptance-tests.md) pass.

The [requirements](01-requirements.md) describe what `smm` has to do and explain the words used here, such as assessor and case file. The [design](02-design.md) explains how it works.

## Phase 0 - Setup
This prepared the project so that every later change is tested automatically before it's accepted. The Taskfile holds the project's commands. Renovate is a service that suggests updates to the tools and libraries that `smm` is built with.

| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-18 | 0.1 | design, README and project docs on GitHub |
| ✅ 2026-12-18 | 0.2 | requirements, acceptance tests and this roadmap |
| ✅ 2026-12-19 | 0.3 | Go skeleton, Taskfile, CI, vulnerability checks, releases, Renovate and their badges |

## Phase 1 - Local CLI
Release: **1.0**

This phase builds the `smm` command, which runs on your own machine with the logins you already have. The riskiest part came first: steps 1.1 to 1.4 tested whether Claude could give verdicts that were good enough, using real vulnerabilities such as PHP2Shell, Java4Shell and Dirty Wrap on made-up systems. The rest was only worth building once that had worked.

The two steps that are left both need time. Step 1.14 compares the verdicts from daily use with what turns out to be true, which can take weeks to become known. Step 1.18 is the final test before the release.

| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-19 | 1.1 | replay tests: sample systems and what was public, hour by hour, for PHP2Shell, Java4Shell and Dirty Wrap |
| ✅ 2026-12-19 | 1.2 | [measure](measurements.md) how many vulnerabilities there are and how soon exploits show |
| ✅ 2026-12-19 | 1.3 | the assessor: verdicts from case files and facts, both read from files, with code checking them |
| ✅ 2026-12-19 | 1.4 | **stop and decide**: are the verdicts good enough to build on? Score them on new cases, as the rules were tuned on the first three. Publish the [scores](measurements.md#are-the-verdicts-good-enough): passed |
| ✅ 2026-12-19 | 1.5 | facts from repos and images, with Syft, a tool that lists the software inside them |
| ✅ 2026-12-19 | 1.6 | facts from Linux machines, local and over SSH |
| ✅ 2026-12-19 | 1.7 | facts from clusters |
| ✅ 2026-12-19 | 1.8 | names and matching, with the Linux kernel handled separately. Answers [Q1](01-requirements.md#open-questions) |
| ✅ 2026-12-19 | 1.9 | the investigator: case files, exploit status, sources, catching up. Answers [Q2](01-requirements.md#open-questions) |
| ✅ 2026-12-19 | 1.10 | what isn't installed: no alerts about a server when only its client library is there. The [numbers](measurements.md#what-isnt-installed) |
| ✅ 2026-12-19 | 1.11 | **look back**: verdicts on CVEs from weeks ago, checked against what the distributions have said since. Also what was missed. The [pass mark](measurements.md#looking-back) |
| ✅ 2026-12-19 | 1.12 | `explain`, with the offer to look |
| ✅ 2026-12-19 | 1.13 | `check`, `status` and `history` |
| ⬜ | 1.14 | **run it live**: `check` every day on real systems from here on, keeping each verdict with its evidence. [Started](measurements.md#the-live-run) on 2026-12-19, to be scored from 2027-01-02, once the answers are known |
| ✅ 2026-12-20 | 1.15 | `config`, profiles and `doctor` |
| ✅ 2026-12-20 | 1.16 | **what daily use showed**: see a kernel module that's blocked on purpose, say whether a route leads from the internet or only a private network, `mute` what's dealt with until a fix comes out |
| ✅ 2026-12-20 | 1.17 | `sources`: follow the security advisories of GitHub projects, because [about half of them](measurements.md#security-advisories-without-a-cve-number) never get a CVE number. `sources suggest` finds projects worth following based on what you run |
| ⬜ | 1.18 | two weeks of daily use, then the [acceptance tests](03-user-acceptance-tests.md). Those that don't depend on time were run on 2026-12-20 and [found five problems](03-user-acceptance-tests.md#what-the-tests-found), which are fixed |
| ✅ 2026-12-20 | 1.19 | the Claude Code skill: [ask about a verdict in chat](claude.md#asking-questions-in-chat) |
| ✅ 2026-12-20 | 1.20 | read a few [named settings](02-design.md#settings-of-programs-in-a-cluster) of Argo CD, Cilium, CoreDNS and Traefik, because many vulnerabilities only matter when an optional feature is turned on |
| ✅ 2026-12-20 | 1.21 | **less noise**: vulnerabilities that [probably don't affect you](02-design.md#when-a-vulnerability-is-unlikely-to-affect-you) no longer sit beside the ones that need an upgrade |
| ✅ 2026-12-20 | 1.22 | judge open vulnerabilities again when the rules change, so that improvements reach what's already on the list |

## Phase 2 - Server and Collectors
Release: **1.1**

Phase 1 only checks when you run it and only reaches systems that your own machine can reach. This phase adds a server that checks every hour and sends a Slack message when you need to do something. Collectors are small programs that run on your servers and virtual machines and report to it. They only ever connect outwards, so they also work behind a firewall.

| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-22 | 2.1 | server: storage, the hourly run, HTTPS. [What exists so far](02-design.md#what-exists-so-far): `smm server`, its image and Helm chart. It reads the CVE list every hour and answers a health check and an API that needs a token. It doesn't check systems until the collectors exist |
| ✅ 2026-12-22 | 2.2 | investigator and assessor pods, with Claude Code installed at startup and your own login from `claude setup-token` or an API key, as [Q3 decided](02-design.md#how-the-server-uses-claude). The server tests them daily and can build a case file through its API |
| ✅ 2026-12-22 | 2.3 | joining: invite codes, collector keys, removing a collector. `smm server invite`, `smm collector join` and `check`, `smm server collectors` and `remove` |
| ✅ 2026-12-22 | 2.4 | collector for servers and VMs: facts, the fixed checks, removing secrets. `smm collector run` reports a Linux machine and answers questions about settings, the server checks those machines every hour and `smm server status` shows the result with how many questions it asked |
| ✅ 2026-12-23 | 2.5 | `.deb`, `.rpm` and `.apk` packages for the collector, signed. The container moved to 2.11, because it needs the same access to the host as `--docker`. They install in clean containers in CI, while the `.deb` runs a collector under systemd on a cloud server |
| ✅ 2026-12-23 | 2.6 | Slack, quiet hours. Urgent at once for each piece of software, the rest in a morning message, never twice ([ADR 0023](adr/0023-send-alerts-through-a-slack-incoming-webhook.md)) |
| ✅ 2026-12-23 | 2.7 | `login`: the CLI shows what the server knows. `status`, `history`, `explain`, `mute` and `unmute` on a logged-in profile ([ADR 0024](adr/0024-a-profile-reads-either-from-this-machine-or-from-a-server.md)) |
| ✅ 2026-12-23 | 2.8 | `upload` for package lists. CycloneDX from CI, with a key like a collector's ([ADR 0025](adr/0025-uploads-use-a-key-like-a-collectors.md)) |
| ✅ 2026-12-23 | 2.9 | Helm chart, which installs the server on a Kubernetes cluster. Published to `ghcr.io` with each release, checked by a schema, tested with `helm test` and installed on kind in CI ([ADR 0026](adr/0026-publish-the-chart-as-an-oci-artifact.md)) |
| ✅ 2026-12-23 | 2.10 | alerts about `smm` itself and the outside monitor. A quiet collector, failing runs, the model not answering and an out-of-date collector, plus a heartbeat to an outside monitor after each run ([ADR 0027](adr/0027-tell-an-outside-monitor-after-each-run.md)) |
| ✅ 2026-12-23 | 2.11 | `--docker`, an option that lets a collector report the containers on a Docker server, plus the collector as a container ([ADR 0028](adr/0028-read-containers-through-dockers-socket-only-when-asked.md)) |
| ✅ 2026-12-25 | 2.12 | acceptance tests |

## Phase 3 - Cluster Collectors
Release: **1.2**

`smm` can already read a Kubernetes cluster from your own machine, using your login. This phase lets a cluster report to the server by itself. One collector covers what's running in the cluster and another runs on each node, which is a machine that the cluster is made of, because some facts can only be read there, such as which parts of the kernel are loaded.

| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-24 | 3.1 | cluster collector: workloads, what's exposed, settings from ConfigMaps. `smm collector run --cluster` covers a real cluster of about 250 systems with under 35 MB of memory ([ADR 0033](adr/0033-a-clusters-collector-asks-the-api-and-sends-only-facts.md)) |
| ✅ 2026-12-24 | 3.2 | packages in running images, from the registry or from Trivy Operator, a scanner that many clusters already run. On the same cluster every running image was covered on the first night, private ones included ([ADR 0035](adr/0035-scan-every-image-a-cluster-runs.md)) |
| ✅ 2026-12-24 | 3.3 | node collector. `smm collector node` reads the kernel of each node as an ordinary user. It runs on six nodes with Talos Linux ([ADR 0036](adr/0036-read-a-nodes-kernel-without-extra-rights.md)) |
| ✅ 2026-12-24 | 3.4 | Helm chart for both, installed on a three-node cluster in CI, with and without the strictest pod security level ([ADR 0037](adr/0037-a-chart-of-its-own-for-the-collectors.md)) |
| ✅ 2026-12-25 | 3.5 | private images in cloud registries whose logins expire within hours, such as Amazon ECR, Google Artifact Registry and Azure Container Registry, using the identity that the cloud gives a pod ([ADR 0039](adr/0039-get-a-clouds-registry-login-with-the-pods-identity.md)). Tested against imitations of the three clouds, not the real ones yet |
| ⬜ | 3.6 | a month of use, then the acceptance tests |
| ⬜ | 3.7 | offer to read the deciding setting when the verdict is **affected** too. For now `smm explain` only offers it with **inconclusive**, but six real nginx vulnerabilities with an unknown setting [all came out as affected](03-user-acceptance-tests.md#phase-3). This changes the instructions that Claude gets for every verdict, so it waits until the live run (step 1.14) has been scored and is then measured on the replay cases |

## Later
These are ideas with no date and no particular order. Some may never be built.

- **Support for teams.** People would have their own logins and permissions, each system would have an owner and everyone could see who is dealing with what.
- **Shared case files.** One public investigator would research each vulnerability and publish the result with a signature, so that every installation doesn't repeat the same work. This depends on [Q4](01-requirements.md#open-questions).
- **High availability.** Several copies of the server would run together, using the Postgres database, so that losing one doesn't stop the checks.
- **Windows collectors.** These would cover vulnerabilities like NemesIIS, which affects web servers on Windows.
- **Managed cloud services.** Databases and functions that a cloud provider runs for you have nowhere to put a collector, so they need another way in.
- **More ways to send alerts.** The first would be a general webhook, which can pass a message to almost any other service.
