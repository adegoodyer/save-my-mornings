# Roadmap
- [Roadmap](#roadmap)
  - [How to Use This](#how-to-use-this)
  - [Phase 0 - Setup](#phase-0---setup)
  - [Phase 1 - Local CLI](#phase-1---local-cli)
  - [Phase 2 - Hub and Server Scouts](#phase-2---hub-and-server-scouts)
  - [Phase 3 - Cluster Scouts](#phase-3---cluster-scouts)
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
| ⬜ | 1.2 | the engine: read, match, judge and check, on facts from files |
| ⬜ | 1.3 | **stop and decide**: are the verdicts good enough to build on? Publish the scores. Answers Q1 |
| ⬜ | 1.4 | facts from repos and images, with Syft |
| ⬜ | 1.5 | facts from Linux servers, local and over SSH |
| ⬜ | 1.6 | facts from clusters |
| ⬜ | 1.7 | sources, with freshness and catching up. Answers Q2 |
| ⬜ | 1.8 | `explain`, with the offer to look |
| ⬜ | 1.9 | `check`, `status` and `history` |
| ⬜ | 1.10 | `config`, profiles and `doctor` |
| ⬜ | 1.11 | `sources suggest` |
| ⬜ | 1.12 | two weeks of daily use, then the acceptance tests |
| ⬜ | 1.13 | the Claude Code skill: ask about a verdict in chat |

## Phase 2 - Hub and Server Scouts
Release: **1.1**

| ✓ | # | Step |
| --- | --- | --- |
| ⬜ | 2.1 | hub: storage, the hourly run, HTTPS |
| ⬜ | 2.2 | judge pod, with its own Claude login. Answers Q3 |
| ⬜ | 2.3 | joining: invite codes, scout keys, removing a scout |
| ⬜ | 2.4 | server scout: facts, the fixed checks, removing secrets |
| ⬜ | 2.5 | `.deb`, `.rpm` and container, signed |
| ⬜ | 2.6 | Slack, quiet hours, `mute` |
| ⬜ | 2.7 | `login`: the CLI shows what the hub knows |
| ⬜ | 2.8 | `upload` for package lists |
| ⬜ | 2.9 | Helm chart |
| ⬜ | 2.10 | alerts about `smm` itself and the outside monitor |
| ⬜ | 2.11 | `--docker` |
| ⬜ | 2.12 | acceptance tests |

## Phase 3 - Cluster Scouts
Release: **1.2**

| ✓ | # | Step |
| --- | --- | --- |
| ⬜ | 3.1 | cluster scout: workloads, what's exposed, settings from ConfigMaps |
| ⬜ | 3.2 | packages in running images, from Trivy Operator or the registry |
| ⬜ | 3.3 | node scout |
| ⬜ | 3.4 | Helm chart for both |
| ⬜ | 3.5 | a month of use, then the acceptance tests |

## Later
In no particular order:

- **teams**: logins, permissions, owners for systems, who is dealing with what
- **high availability**: several hubs, Postgres
- **Windows scouts**: for exploits like NemesIIS
- **managed cloud services**: databases and functions with nowhere to put a scout
- **more alert channels**: a general webhook first
