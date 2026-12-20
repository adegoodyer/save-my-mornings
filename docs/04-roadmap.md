# Roadmap
- [Roadmap](#roadmap)
  - [How to Use This](#how-to-use-this)
  - [Phase 0 - Setup](#phase-0---setup)
  - [Phase 1 - Local CLI](#phase-1---local-cli)
  - [Phase 2 - Server and Collectors](#phase-2---server-and-collectors)
  - [Phase 3 - Cluster Collectors](#phase-3---cluster-collectors)
  - [Later](#later)

## How to Use This
- the [requirements](01-requirements.md) say what, the [design](02-design.md) says how, this says in what order
- each phase is useful by itself. It's done when its [acceptance tests](03-user-acceptance-tests.md) pass
- one step at a time: finish it, test it, tick it

## Phase 0 - Setup
| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-18 | 0.1 | design, README and project docs on GitHub |
| ✅ 2026-12-18 | 0.2 | requirements, acceptance tests and this roadmap |
| ✅ 2026-12-19 | 0.3 | Go skeleton, Taskfile, CI, vulnerability checks, releases, Renovate and their badges |

## Phase 1 - Local CLI
Release: **1.0**

| ✓ | # | Step |
| --- | --- | --- |
| ✅ 2026-12-19 | 1.1 | replay tests: sample systems and what was public, hour by hour, for PHP2Shell, Java4Shell and Dirty Wrap |
| ✅ 2026-12-19 | 1.2 | [measure](measurements.md) how many vulnerabilities there are and how soon exploits show |
| ✅ 2026-12-19 | 1.3 | the assessor: verdicts from case files and facts, both read from files, with code checking them |
| ✅ 2026-12-19 | 1.4 | **stop and decide**: are the verdicts good enough to build on? Score them on new cases, as the rules were tuned on the first three. Publish the [scores](measurements.md#are-the-verdicts-good-enough): passed |
| ✅ 2026-12-19 | 1.5 | facts from repos and images, with Syft |
| ✅ 2026-12-19 | 1.6 | facts from Linux machines, local and over SSH |
| ✅ 2026-12-19 | 1.7 | facts from clusters |
| ✅ 2026-12-19 | 1.8 | names and matching, with the Linux kernel handled separately. Answers Q1 |
| ✅ 2026-12-19 | 1.9 | the investigator: case files, exploit status, sources, catching up. Answers Q2 |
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

| ✓ | # | Step |
| --- | --- | --- |
| ⬜ | 2.1 | server: storage, the hourly run, HTTPS |
| ⬜ | 2.2 | investigator and assessor pods, with a Claude login. Answers Q3 |
| ⬜ | 2.3 | joining: invite codes, collector keys, removing a collector |
| ⬜ | 2.4 | collector for servers and VMs: facts, the fixed checks, removing secrets |
| ⬜ | 2.5 | `.deb`, `.rpm` and container, signed |
| ⬜ | 2.6 | Slack, quiet hours |
| ⬜ | 2.7 | `login`: the CLI shows what the server knows |
| ⬜ | 2.8 | `upload` for package lists |
| ⬜ | 2.9 | Helm chart |
| ⬜ | 2.10 | alerts about `smm` itself and the outside monitor |
| ⬜ | 2.11 | `--docker` |
| ⬜ | 2.12 | acceptance tests |

## Phase 3 - Cluster Collectors
Release: **1.2**

| ✓ | # | Step |
| --- | --- | --- |
| ⬜ | 3.1 | cluster collector: workloads, what's exposed, settings from ConfigMaps |
| ⬜ | 3.2 | packages in running images, from Trivy Operator or the registry |
| ⬜ | 3.3 | node collector |
| ⬜ | 3.4 | Helm chart for both |
| ⬜ | 3.5 | a month of use, then the acceptance tests |

## Later
In no particular order:

- **teams**: logins, permissions, owners for systems, who is dealing with what
- **shared case files**: one public investigator, with a signed feed. Answers Q4
- **high availability**: several copies of the server, Postgres
- **Windows collectors**: for exploits like NemesIIS
- **managed cloud services**: databases and functions with nowhere to put a collector
- **more alert channels**: a general webhook first
