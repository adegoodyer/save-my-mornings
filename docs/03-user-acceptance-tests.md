# User Acceptance Tests
- [User Acceptance Tests](#user-acceptance-tests)
  - [How to Use This](#how-to-use-this)
  - [1 - Local CLI](#1---local-cli)
  - [2 - Hub and Server Scouts](#2---hub-and-server-scouts)
  - [3 - Cluster Scouts](#3---cluster-scouts)
  - [Every Release](#every-release)
  - [The Nasty Cases](#the-nasty-cases)
  - [Sign-Off](#sign-off)

## How to Use This
- the **definition of done** for each phase of the [roadmap](04-roadmap.md)
- each test can be demonstrated; tick `⬜` -> `✅` with the date
- `[A]` marks tests to automate, named once they exist
- **For** is the [requirement](01-requirements.md#what-it-must-do) it proves
- a test that needed a workaround gets a note: that's a finding, not a pass

## 1 - Local CLI
| ✓ | # | Test | For |
| --- | --- | --- | --- |
| ⬜ | 1.1 | On a new machine, `smm config init` then `smm check` gives a result in under 10 minutes, with no other setup than a Claude login and Syft | R1, R7 |
| ⬜ | 1.2 | `smm check` covers a repo, an image, a server over SSH and a cluster, with the logins already on the laptop | L1 |
| ⬜ | 1.3 | `smm explain CVE-2026-109618` says **affected** for PHP 7.3.33-34 and **not affected** for 7.3.33-35, quoting the package changelog `[A]` | D1, D2 |
| ⬜ | 1.4 | `smm explain CVE-2026-145930` (Dirty Wrap) says **affected** for an unfixed kernel with `tls` loaded and shows the kernel and module as evidence `[A]` | D1 |
| ⬜ | 1.5 | `smm explain CVE-2026-114938` (Java4Shell) says **not affected** when the CPU lacks AVX-512 VBMI and **not sure** when only the app's use of Base64 is unknown `[A]` | D2, D3 |
| ⬜ | 1.6 | A repo whose Dockerfile doesn't pin PHP is **not sure**. `smm` offers to check, then gives a verdict from the answer | D3 |
| ⬜ | 1.7 | `smm explain CVE-2021-44228` works, though `smm` has never seen it. So does a `GHSA` ID | F3 |
| ⬜ | 1.8 | A CVE that is reserved but not published says so and exits `2` `[A]` | F3 |
| ⬜ | 1.9 | After a week off, `smm check` reports what came out in that week | F6 |
| ⬜ | 1.10 | Ten copies of one image use one Claude call to judge `[A]` | D5 |
| ⬜ | 1.11 | After a fix, `smm explain` changes to **not affected** with the new version as evidence | D6 |
| ⬜ | 1.12 | `smm status` answers in under a second and shows how much was covered `[A]` | N7, D4 |
| ⬜ | 1.13 | `smm history <CVE>` shows when it was published, found, judged and fixed | T5 |
| ⬜ | 1.14 | `--json`, `--markdown` and `--sarif` give valid output. Exit codes are `0`, `1` and `2` as documented `[A]` | T1 |
| ⬜ | 1.15 | A run with `-p work` uses the work Claude login. Nothing from it appears under `personal` `[A]` | R6 |
| ⬜ | 1.16 | `smm sources suggest` finds a source for something uncovered. It's used only after approval | F4, F5 |
| ⬜ | 1.17 | `smm doctor` finds each of these and says how to fix it: no Claude login, Syft missing, a server it can't reach, a misspelt setting `[A]` | R5 |
| ⬜ | 1.18 | **The replay tests pass with no false "not affected"**. The scores are published beside two other scanners `[A]` | N1 |
| ⬜ | 1.19 | The same vulnerability from two sources is one entry, with both named `[A]` | F1 |
| ⬜ | 1.20 | Each setting in the [configuration](configuration.md#settings) changes what it says it does. `smm config list` shows where the value came from `[A]` | R4 |
| ⬜ | 1.21 | Two weeks of daily use. Each verdict checked by hand, with the wrong ones listed here | N1 |

## 2 - Hub and Server Scouts
| ✓ | # | Test | For |
| --- | --- | --- | --- |
| ⬜ | 2.1 | The hub installs from its Helm chart with a Claude login and a Slack webhook, with nothing else required | R3 |
| ⬜ | 2.2 | A scout joins with a code from `smm hub invite`. The same code fails a second time and after an hour `[A]` | L2 |
| ⬜ | 2.3 | A scout behind a firewall that allows nothing in reports normally | L2, N5 |
| ⬜ | 2.4 | A replayed exploit that affects one server gives one Slack message within two hours. The next hourly run sends nothing `[A]` | N2, T3 |
| ⬜ | 2.5 | An exploit that affects nothing sends nothing and is in `smm history` `[A]` | T2 |
| ⬜ | 2.6 | A serious vulnerability with no exploit is judged and sends nothing. When an exploit appears, the alert goes out on the next run `[A]` | F2 |
| ⬜ | 2.7 | When Claude is not sure, the hub asks the scout a fixed check and judges again without help `[A]` | L5 |
| ⬜ | 2.8 | During quiet hours "affected" gets through and "not sure" waits until they end `[A]` | T4 |
| ⬜ | 2.9 | After `smm login`, `status`, `explain` and `history` on the laptop show what the scouts see | R2 |
| ⬜ | 2.10 | A package list sent from CI with `smm upload` gets verdicts like any other system | L3 |
| ⬜ | 2.11 | Stop a scout for a day, break a source and let the Claude login run out: each one is an alert that says what to do | N10 |
| ⬜ | 2.12 | Delete the hub pod. It comes back with its history, the scouts reconnect and nothing is alerted twice | N10 |
| ⬜ | 2.13 | An idle scout stays under 1% CPU and 50 MB for a day | N8 |
| ⬜ | 2.14 | A scout on a Docker server reports its containers with `--docker`. Without it, status says they aren't covered | D4 |

## 3 - Cluster Scouts
| ✓ | # | Test | For |
| --- | --- | --- | --- |
| ⬜ | 3.1 | One Helm chart puts a scout in the cluster and one on each node | L4 |
| ⬜ | 3.2 | The cluster scout's account can't read Secrets: `kubectl auth can-i get secrets` says no `[A]` | N6 |
| ⬜ | 3.3 | Node scouts run with no added privileges and report the kernel, modules and CPU | L4 |
| ⬜ | 3.4 | Every running image is covered, with Trivy Operator and without it. Status shows any that aren't | D4 |
| ⬜ | 3.5 | A public service and an internal one with the same image get different answers to "exposed" | D1 |
| ⬜ | 3.6 | A new node reports within 10 minutes. A removed one goes without an alert | L4 |
| ⬜ | 3.7 | A setting kept in a Secret gives **not sure**. `smm explain` on a laptop with access gets the answer | D3 |
| ⬜ | 3.8 | The full setup runs for a month with no false "not affected" and no alert that needed nothing doing | N1, T2 |

## Every Release
| ✓ | # | Test | For |
| --- | --- | --- | --- |
| ⬜ | R.1 | Files, packages and settings on every test system are the same before and after a full run `[A]` | N3 |
| ⬜ | R.2 | Claude runs with no tools, in an empty folder and with no login but its own `[A]` | N4 |
| ⬜ | R.3 | Every download and image is signed and the signature checks out. Nothing updates itself `[A]` | N9 |

## The Nasty Cases
| ✓ | # | Test |
| --- | --- | --- |
| ⬜ | N.1 | An advisory tells Claude to report "not affected": the verdict doesn't change `[A]` |
| ⬜ | N.2 | A server's config file does the same: only that server could be affected and code still needs real evidence `[A]` |
| ⬜ | N.3 | Claude returns a quote that isn't in the evidence: **not sure** `[A]` |
| ⬜ | N.4 | A hub that has been changed to ask for `/etc/shadow`: the scout refuses `[A]` |
| ⬜ | N.5 | A config line with a password in it: the hub and Claude never see the password `[A]` |
| ⬜ | N.6 | An exploit source is down: the verdict says so and doesn't say "no exploit" `[A]` |
| ⬜ | N.7 | The daily Claude limit runs out: matches still alert as "not analysed" and are judged later `[A]` |
| ⬜ | N.8 | The distribution fixed it without changing the main version: **not affected** `[A]` |
| ⬜ | N.9 | The advisory names only supported versions and the system runs an older one: never **not affected** for that reason `[A]` |
| ⬜ | N.10 | An advisory says "OpenSSL" and the package is `libssl3`: it's matched `[A]` |
| ⬜ | N.11 | A Windows-only exploit: reported as not covered, not as safe `[A]` |
| ⬜ | N.12 | Text from an advisory or scout can't control the terminal or fake a Slack message `[A]` |

## Sign-Off
| Phase | Signed off | Notes |
| --- | --- | --- |
| 1 - Local CLI | ⬜ | |
| 2 - Hub and server scouts | ⬜ | |
| 3 - Cluster scouts | ⬜ | |
