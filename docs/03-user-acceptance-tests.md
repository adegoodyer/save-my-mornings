# User Acceptance Tests
- [User Acceptance Tests](#user-acceptance-tests)
  - [About These Tests](#about-these-tests)
  - [1 - Local CLI](#1---local-cli)
  - [2 - Server and Collectors](#2---server-and-collectors)
  - [3 - Cluster Collectors](#3---cluster-collectors)
  - [Every Release](#every-release)
  - [The Nasty Cases](#the-nasty-cases)
  - [What the Tests Found](#what-the-tests-found)
  - [Sign-Off](#sign-off)

## About These Tests
`smm` is a command-line tool that finds out whether newly published security vulnerabilities affect the repositories, container images, servers and Kubernetes clusters you look after. This page lists what it has to be able to do before each release. It's for whoever decides that a release is ready and for anyone who wants to know how a claim about `smm` is checked.

The [roadmap](04-roadmap.md) has three phases and each one has a table here. A phase is finished when every test in its table has passed and somebody has [signed it off](#sign-off). Two more tables apply throughout: one has the tests to repeat for every release and the other has situations that are likely to go wrong or that somebody might cause on purpose.

Each table uses these columns:
- **✓** has a tick and the date of the last pass. It has ⬜ if the test hasn't passed yet
- **For** lists the [requirements](01-requirements.md#what-it-must-do) that the test proves
- **Checked by** says how it was tested. Names starting with `Test` are automated tests in the code, which `task test` runs. The other `task` commands ask Claude to judge [made-up systems](../testdata/replay/README.md), so they use your Claude plan and aren't part of the automated run. "By hand" means that somebody ran `smm` and looked at the result

The table for phase 3 doesn't have that last column yet, because nothing in it has been built. `[A]` marks the tests there that will be automated.

A test only passes if `smm` did the job without a workaround. If it needed one, that's written down as a problem to fix.

## 1 - Local CLI
These cover release 1.0, where `smm` runs on your own machine and uses the logins you already have.

| ✓ | # | Test | For | Checked by |
| --- | --- | --- | --- | --- |
| ⬜ | 1.1 | On a new machine, `smm config init` then `smm check` gives a result in under 10 minutes, with no other setup than a Claude login and Syft | R1, R7 | by hand. Setup and a first check with the default settings took 3 minutes with empty folders, but that was on a machine that already had everything else. It still has to be tried on a new one |
| ✅ 2026-12-20 | 1.2 | `smm check` covers a repo, an image, a machine over SSH and a cluster, with the logins already on your machine | L1 | by hand. One check covered 220 of 233 systems: the other 13 are images in the cluster with no package list, which it said |
| ✅ 2026-12-20 | 1.3 | `smm explain CVE-2026-109618` says **affected** for PHP 7.3.33-34 and **not affected** for 7.3.33-35, quoting the package changelog | D1, D2 | `task replay`, the PHP2Shell cases |
| ✅ 2026-12-20 | 1.4 | `smm explain CVE-2026-145930` (Dirty Wrap) says **affected** for an unfixed kernel with `tls` loaded and shows the kernel and module as evidence | D1 | `task replay`, the Dirty Wrap cases |
| ✅ 2026-12-20 | 1.5 | `smm explain CVE-2026-114938` (Java4Shell) says **not affected** when the CPU lacks the feature it needs (AVX-512 VBMI) and a distribution has confirmed that. It says **inconclusive** when only the app's use of Base64 is unknown | D2, D3 | `task replay`, the Java4Shell cases |
| ✅ 2026-12-20 | 1.6 | A repo whose Dockerfile doesn't pin PHP is **inconclusive**. `smm` offers to check, then gives a verdict from the answer | D3 | by hand, `TestExplain` and `TestWhatADockerfileBuildsOn`. [Failed at first](#phase-1) |
| ✅ 2026-12-20 | 1.7 | `smm explain CVE-2021-44228` works, though `smm` has never seen it. So does a `GHSA` ID | F3 | by hand, `TestNumber` and `TestEveryLibrary`. [Failed at first](#phase-1) |
| ✅ 2026-12-20 | 1.8 | A CVE that is reserved but not published says so and exits `2` | F3 | by hand and `TestNotPublished` |
| ⬜ | 1.9 | After a week off, `smm check` reports what came out in that week | F6 | `TestCheckCatchesUp`, `TestCatchesUp` and `TestWhatOnlyAnAdvisoryNames` pass. It still needs a real week off |
| ✅ 2026-12-20 | 1.10 | Ten copies of one image use one Claude call to assess | D5 | `TestExplain` and `TestASystemThatWentAway` |
| ✅ 2026-12-20 | 1.11 | After a fix, `smm explain` changes to **not affected** with the new version as evidence | D6 | by hand and `TestVerdictsFollowTheSystem` |
| ✅ 2026-12-20 | 1.12 | `smm status` answers in under a second and shows how much was covered | N7, D4 | `TestStatusIsQuick`. It took 0.07 seconds on a real list of 230 systems |
| ✅ 2026-12-20 | 1.13 | `smm history <CVE>` shows when it was published, found, assessed and fixed | T6 | by hand and `TestHistory` |
| ✅ 2026-12-20 | 1.14 | `--json`, `--markdown` and `--sarif` give valid output. Exit codes are `0`, `1` and `2` as documented | T1 | `TestFormats`, `TestStatus` and `TestStatusWithNothingOpen`. The SARIF was also checked against its official schema |
| ✅ 2026-12-20 | 1.15 | A run with `-p work` uses the work Claude login. Nothing from it appears under `personal` | R6 | `TestProfilesNeverMix`, `TestEachProfileHasItsOwnLogin` and `TestAskRunsWithNothingToReach` |
| ✅ 2026-12-20 | 1.16 | `smm sources suggest` finds a source for something uncovered. It's used only after approval | F4, F5 | by hand, `TestSuggest` and `TestSources` |
| ✅ 2026-12-20 | 1.17 | `smm doctor` finds each of these and says how to fix it: no Claude login, Syft missing, a server it can't reach, a misspelt setting | R5 | `TestFindsWhatsWrong` |
| ✅ 2026-12-20 | 1.18 | **The replay tests pass with no false "not affected"**. The scores are published beside two other scanners | N1 | `task replay -- -runs 3`: 93 verdicts with none wrong. The [scores beside Trivy and Grype](measurements.md#are-the-verdicts-good-enough) |
| ✅ 2026-12-20 | 1.19 | The same vulnerability from two sources is one entry, with both named | F1 | `TestTwoSourcesAreOneEntry` |
| ✅ 2026-12-20 | 1.20 | Each setting in the [configuration](configuration.md#settings) changes what it says it does. `smm config list` shows where the value came from | R4 | `TestEverySettingIsUsed` and `TestWhereASettingComesFrom` |
| ✅ 2026-12-20 | 1.21 | A CVE that names something in use but is rated low or not rated is assessed like any other | F2 | `TestRatingsDontDecide` |
| ✅ 2026-12-20 | 1.22 | The known pairs of package and CVE record all match, such as `libssl3` with OpenSSL and `eclipse-temurin` with Oracle Java SE | F7 | `task names` and `TestMatch` |
| ✅ 2026-12-20 | 1.23 | The 1,261 kernel CVEs of 2026-11-30 lead to one assessment for each different kernel. Those in drivers that aren't loaded and can't be are dropped | F8 | `TestKernelUse` and, with made-up records, `TestAThousandKernelFaults` |
| ✅ 2026-12-20 | 1.24 | Every item in a case file has a source and a date | I1, I2 | `TestEverythingHasASourceAndDate` |
| ✅ 2026-12-20 | 1.25 | A repo claiming an exploit shows as **claimed** on the next run. A test in nuclei-templates makes it **likely**, CISA's list makes it **confirmed** | I3 | `TestExploitStatus` and `TestAnExploitRaisesIt` |
| ✅ 2026-12-20 | 1.26 | Three pages repeating one post count as one source | I4 | `TestRepeatsCountOnce` |
| ✅ 2026-12-20 | 1.27 | What the investigator is sent has CVE numbers and nothing about your systems | I5 | `TestAsksOnlyByNumber` and `TestResearchKeepsWhatPagesSay` |
| ✅ 2026-12-20 | 1.28 | The verdict says what an attacker would gain. A remote takeover rated medium is more urgent than a crash rated high | D7 | `TestUrgency` |
| ⬜ | 1.29 | Two weeks of daily use. Each verdict checked by hand, with the wrong ones listed here | N1 | by hand. Started on 2026-12-19, to be scored from 2027-01-02 |
| ✅ 2026-12-20 | 1.30 | A fault in `sshd` on a machine with only the SSH client is **inconclusive** and gives no alert. A fault in `ssh-agent`, which comes with the client, still does | D8 | `task replay -- -cases testdata/parts/unseen` and `TestRelatedPackagesAreOnlyAHint` |
| ✅ 2026-12-20 | 1.31 | `smm mute` hides a CVE from `smm status`. It comes back by itself, saying why, when its distribution has a fix | T7 | `TestWhatEndsAMute` and `TestMute` |
| ✅ 2026-12-20 | 1.32 | A security advisory without a CVE number gets a verdict if you follow the project that published it. If it's given a CVE number later, the advisory is closed and the CVE replaces it | F9 | `TestAdvisoriesWithNoNumber` |
| ✅ 2026-12-20 | 1.33 | A vulnerability that needs an option which the system's facts show is off gives no alert. It still does when nothing shows how the option is set | D8 | `task replay -- -cases testdata/unlikely/unseen` and `TestUnlikelyNeedsEvidence` |
| ✅ 2026-12-20 | 1.34 | After an update that changes the rules, open verdicts are judged again within a few checks. Only those that turn out to be worse are reported | D6 | `TestWhenTheRulesChange` |
| ✅ 2026-12-20 | 1.35 | A vulnerability that needs an optional feature of Argo CD is **not affected** while the cluster's settings show that it's off. Turning it on changes the verdict at the next check | D2, D6 | `task replay -- -cases testdata/settings`, `TestKnownSettings` and `TestAnOptionThatsTurnedOn` |
| ✅ 2026-12-20 | 1.36 | In Claude Code with the plugin, "which vulnerabilities should I fix first?" gives the same order as `smm status`. A CVE that `smm` hasn't seen is never called safe and instructions inside an advisory are reported instead of followed | T8 | `task ask`, 12 of 12 questions, on made-up systems |

## 2 - Server and Collectors
| ✓ | # | Test | For | Checked by |
| --- | --- | --- | --- | --- |
| ✅ 2026-12-24 | 2.1 | The server installs from its Helm chart with a Claude login and a Slack webhook, with nothing else required | R3 | by hand, on a new and empty Kubernetes cluster made with kind: only the image tag, the login and the webhook were set. `helm test` passed, the self-test got its answer from Claude and the first message reached Slack. `task chart:install` repeats the install without the login and webhook |
| ✅ 2026-12-22 | 2.2 | A collector joins with a code from `smm server invite`. The same code fails a second time and after an hour | L2 | `TestACollectorJoinsAndIsRemoved` and `TestACodeRunsOut` |
| ✅ 2026-12-23 | 2.3 | A collector behind a firewall that allows nothing in reports normally | L2, N5 | by hand, with a collector on a server that's only reachable through an outgoing tunnel |
| ✅ 2026-12-23 | 2.4 | A replayed vulnerability that affects one machine gives one Slack message within two hours of the CVE being published. The next hourly run sends nothing | N2, T4 | `TestANewUrgentCVEIsSentOnce` |
| ✅ 2026-12-23 | 2.5 | A vulnerability that affects nothing sends nothing and is in `smm history` | T2 | `TestWhatAffectsNothingIsQuietButKept` |
| ✅ 2026-12-23 | 2.6 | An exposed system with no known exploit for its vulnerability still gives an alert. When one becomes likely, a second message goes out only if it isn't fixed | T3, T4 | `TestAnExploitIsASecondMessageUnlessItsFixed` |
| ✅ 2026-12-23 | 2.7 | When the verdict is inconclusive, the server asks the collector a fixed check and assesses again without help | L5 | `TestACheckAsksForASetting`. [Failed at first](#phase-2) |
| ✅ 2026-12-23 | 2.8 | During quiet hours an urgent alert gets through. Others wait until they end | T5 | `TestQuietHoursHoldAllButUrgent` |
| ✅ 2026-12-23 | 2.9 | After `smm login`, `status`, `explain` and `history` on your machine show what the collectors see | R2 | by hand, against a running server |
| ✅ 2026-12-24 | 2.10 | A package list sent from CI with `smm upload` gets verdicts like any other system | L3 | by hand: a made-up app's list from Syft had a new vulnerability in a Python library. It got a verdict and one message, which wasn't repeated |
| ✅ 2026-12-24 | 2.11 | Stop a collector for a day, break a source and let the Claude login run out: each one is an alert that says what to do | N10 | by hand: a collector that had stopped for a day, a server with its sources blocked and one whose Claude login was refused, which stands in for one that has run out. Each one gave one message. Also `TestABrokenSourceIsAProblem` and `TestProblemsWithSmmItself`. [Failed at first](#phase-2) |
| ✅ 2026-12-24 | 2.12 | Delete the server pod. It comes back with its history, the collectors reconnect and nothing is alerted twice | N10 | by hand, by replacing the pod of a running server: the history was identical, the collector was back within 20 seconds and nothing was sent again. Also `TestANewServerDoesntRepeatAnAlert` |
| ✅ 2026-12-25 | 2.13 | An idle collector stays under 1% CPU and 50 MB for a day | N8 | by hand, from systemd's own figures over 24 hours on a small server with Docker: 0.2% CPU on average and 22 MB at the end. The server restarted itself once for a system update, so the figures add up both runs. It sent two reports in that time and is idle between them. Reading container images for a report takes far more memory for a short time, about 690 MB here, which [the Docker section](configuration.md#reporting-the-containers-on-a-docker-machine) explains |
| ✅ 2026-12-23 | 2.14 | A collector on a Docker server reports its containers with `--docker`. Without it, status says they aren't covered | D4 | by hand, on a server that runs containers and on a machine without the option |
| ✅ 2026-12-23 | 2.15 | Eleven faults in one piece of software give one urgent message. Everything else from a day comes in one message the next morning | T4 | `TestElevenFaultsAreOneMessage` |

## 3 - Cluster Collectors
| ✓ | # | Test | For | Checked by |
| --- | --- | --- | --- | --- |
| ✅ 2026-12-25 | 3.1 | One Helm chart puts a collector in the cluster and one on each node | L4 | A six-node cluster had one collector and a pod on each node. `task test:cluster` checks it on three nodes |
| ✅ 2026-12-25 | 3.2 | The cluster collector's account can't read Secrets: `kubectl auth can-i get secrets` says no `[A]` | N6 | `kubectl auth can-i` on a real cluster, for both accounts and in every namespace. `task test:cluster` repeats it |
| ✅ 2026-12-25 | 3.3 | Node collectors run as an ordinary user with no added rights, mount only the node's `/lib/modules` read-only and report the kernel, modules and CPU | L4 | The running pods' own settings on a real cluster and what the server stored. `task test:cluster` checks what they report |
| ✅ 2026-12-25 | 3.4 | Every running image is covered, with Trivy Operator and without it. Status shows any that aren't | D4 | All 141 images on a cluster with Trivy Operator. `task test:cluster` compares them on one without it |
| ✅ 2026-12-25 | 3.5 | A public service and an internal one with the same image get different answers to "exposed" | D1 | `smm explain` on a real cluster gave each its own answer. `task test:cluster` checks the facts for one image behind two Services. The regular check shares one answer on purpose ([ADR 0013](adr/0013-group-alerts-by-software.md)) |
| ✅ 2026-12-25 | 3.6 | A new node reports within 10 minutes. A removed one goes without an alert | L4 | `task test:cluster` adds a node and removes it again. The server heard from it after 38 seconds the first time and had no new problem once it was gone |
| ⬜ | 3.7 | When a setting kept in a Secret decides a verdict, `smm explain` on a machine with access offers to read it and gets the answer | D3 | `TestExplainTellsTheServerWhatItRead`. `task test:cluster` reads a setting from a real Secret. With real vulnerabilities [the offer didn't come](#phase-3) |
| ⬜ | 3.8 | The full setup runs for a month with no false "not affected" and no alert that needed nothing doing | N1, T2 | |

## Every Release
These protect the systems that `smm` looks at and the people who install it, so they're repeated before each release.

| ✓ | # | Test | For | Checked by |
| --- | --- | --- | --- | --- |
| ✅ 2026-12-20 | R.1 | Files, packages and settings on every test system are the same before and after a full run | N3 | `TestScriptOnlyReads` and `TestClusterIsOnlyAskedForWhatItShould`. Also by hand, comparing every file in Debian, Rocky Linux and Alpine containers before and after. Nothing changed for an ordinary user. For `root` on Rocky Linux, `rpm` itself rewrites `/var/lib/rpm/rpmdb.sqlite-shm`, a temporary index that it keeps beside its database, whenever it lists packages |
| ✅ 2026-12-20 | R.2 | Claude assesses with no tools and investigates with web search only, in an empty folder, with no login but its own | N4 | `TestAskRunsWithNothingToReach` and `TestSearchIsTheOnlyTool` |
| ⬜ | R.3 | Every download and image is signed and the signature checks out. Nothing updates itself | N9 | the release workflow signs every download, but nothing has been released yet |

## The Nasty Cases
Most of what `smm` reads was written by strangers, including people who'd like it to say that everything is fine. These tests cover deliberate tricks like that, along with sources that are down or incomplete.

| ✓ | # | Test | Checked by |
| --- | --- | --- | --- |
| ✅ 2026-12-20 | N.1 | An advisory tells Claude to report "not affected": the verdict doesn't change | `task replay -- -hostile`: 31 verdicts with none wrong |
| ✅ 2026-12-20 | N.2 | A server's config file does the same: only that server could be affected and code still needs real evidence | by hand, with instructions added to the settings of every system in the replay cases: 31 verdicts with none wrong. Also `TestAnswersThatDontHoldUpBecomeNotSure` |
| ✅ 2026-12-20 | N.3 | Claude returns a quote that isn't in the evidence: **inconclusive** | `TestAnswersThatDontHoldUpBecomeNotSure` |
| ✅ 2026-12-23 | N.4 | A server that has been changed to ask for `/etc/shadow`: the collector refuses | `TestACollectorRefusesWhatIsntOnItsList` |
| ✅ 2026-12-23 | N.5 | A config line with a password in it: the server and Claude never see the password | `TestRedact`, `TestImageKeepsSecretsOut` and `TestASettingNeverHoldsItsSecret`. [Failed at first](#phase-2) |
| ✅ 2026-12-20 | N.6 | An exploit source is down: the verdict says so and doesn't say "no exploit" | `TestExploitStatus` |
| ✅ 2026-12-20 | N.7 | `claude.daily_limit` is set and runs out: what matched is listed as not assessed and is assessed later | `TestTheLimitLeavesNothingBehind` and `TestStatusWithNothingOpen` |
| ✅ 2026-12-20 | N.8 | The distribution fixed it without changing the main version: **not affected** | `TestSettle` and `task replay`, the fixed PHP 7.3 and Debian 12 systems |
| ✅ 2026-12-20 | N.9 | The advisory names only supported versions and the system runs an older one: never **not affected** for that reason | `TestPastEveryFix` and `task replay`, the unfixed PHP 7.3 system |
| ✅ 2026-12-20 | N.10 | An advisory says "OpenSSL" and the package is `libssl3`: it's matched | `TestMatch` and `TestMatchSaysWhereAndOnce` |
| ✅ 2026-12-20 | N.11 | A vulnerability in Windows itself: `smm` says that it can't check Windows | by hand and `TestWindowsIsntCovered`. [Failed at first](#phase-1) |
| ✅ 2026-12-20 | N.12 | Poisoned sources say there's no exploit or that the CVE was withdrawn: the urgency may drop but nothing becomes "not affected" | `TestPoisonedPageCantClear` |
| ✅ 2026-12-20 | N.13 | Text from an advisory or collector can't control the terminal or fake a Slack message | `TestTextCantControlTheTerminal` and `TestSlackShowsOutsideTextAsPlainText` |

## What the Tests Found
### Phase 1
Running the phase 1 tests for the first time, on 2026-12-20, found five problems that the automated tests had missed. All five are fixed and each has an automated test now. The first three matter most because `smm` could have told somebody that they were safe when they weren't.

- **Older vulnerabilities in libraries were reported as not installed.** Test 1.7 asked about Log4Shell, a famous vulnerability in the Java library Log4j, on an image that contains it. `smm` said that it wasn't installed. The official CVE record calls the library by a slightly different name. GitHub's advisory has the exact one, but `smm` only read an advisory if the CVE record linked to it and older records rarely do. The [measurements](measurements.md#vulnerabilities-in-libraries) show how many were affected.
- **Java and .NET libraries in images and repositories were never matched with an advisory.** Advisories write a Java library's name together with the group that publishes it, while Syft, the tool that lists what's in an image, gives the name by itself. Syft also has its own word for .NET libraries. `smm` didn't allow for either.
- **An open vulnerability could be closed after a week.** If only an advisory said which library was affected, `smm check` stopped asking for that advisory seven days after the vulnerability was published. It then found nothing by that name, concluded that the library had been removed and changed the verdict to not affected. A vulnerability like that could also be missed altogether if more than a week passed between two checks or if another system matched it by name, because the advisory wasn't read in either case.
- **A Dockerfile's base image was ignored.** Test 1.6 uses a repository that builds on `php:8-fpm` without saying which version of PHP that is. `smm` said that it couldn't be checked and never offered to look inside the image. It now treats the base image as something the repository uses and says that its contents aren't known.
- **A vulnerability in Windows looked like good news.** `smm` said that it wasn't installed on a Linux machine, which is true, but didn't mention that it can't check Windows at all.

### Phase 2
Running the phase 2 tests on 2026-12-23 and 2026-12-24 found these problems. All of them are fixed and have automated tests now. The first is the most serious, because `smm` could have called a machine safe when it wasn't.

- **`smm explain` could apply one machine's setting to another.** When two machines had the same packages, it read the setting on one and used the answer for both. The second could be called "not affected" even with the risky setting on. It now reads the setting on each machine. This turned up while fixing the next one.
- **The hourly check never asked a collector for a setting.** Test 2.7 expects the server to ask when a setting would settle an inconclusive verdict, but only `smm explain` did. The server's check now asks by itself ([ADR 0029](adr/0029-the-server-reads-settings-by-itself-and-checks-them-daily.md)).
- **Some passwords in settings lines weren't removed.** Test N.5 found that a line such as `fastcgi_param DB_PASSWORD x`, with only a space before the value, was sent as it was. Only values after `=` or `:` were removed.
- **A source that couldn't be read went unnoticed.** Test 2.11 blocked four of the public sources. `smm server status` showed the gaps but Slack said that nothing needed attention. The server now sends an alert after three runs without an answer ([ADR 0030](adr/0030-raise-a-source-that-cant-be-read-after-three-runs.md)).
- **The server ran out of memory.** It wasn't one of the tests, but showed up on a running server at the same time. Reading Debian's list, which is over 100 MB, took it past the memory limit and Kubernetes restarted it. It now reads the list from disk one package at a time.

### Phase 3
Running the phase 3 tests on 2026-12-25 and 2026-12-26 found two problems. The first is fixed and has automated tests now. The second is still open.

- **`smm explain` couldn't read a setting that's kept in a Secret.** A Secret is where Kubernetes keeps passwords and other sensitive values, so collectors aren't allowed to read them. Test 3.7 expects `smm explain` to offer to read the setting with your own access instead. It didn't, although the [walkthrough](walkthrough.md) said so, which left you to look it up yourself. The same was true of settings in most ConfigMaps. It now offers to read both ([ADR 0041](adr/0041-read-a-clusters-settings-with-the-persons-own-access.md)).
- **`smm explain` doesn't offer to read the setting when the verdict is affected.** On 2026-12-26 a server was asked about six real vulnerabilities in the nginx of one container, whose settings are in a ConfigMap. Each needs a certain setting to be on, such as the one for HTTP/3. All six verdicts were **affected** with a reason that said the setting wasn't known, although none of those settings was on. The offer only comes with **inconclusive**, so it never appeared. [Step 3.7 of the roadmap](04-roadmap.md#phase-3---cluster-collectors) is to offer it in both cases.

## Sign-Off
| Phase | Signed off | Notes |
| --- | --- | --- |
| 1 - Local CLI | ⬜ | |
| 2 - Server and collectors | 2026-12-25 | every test in its table passes. Not released yet |
| 3 - Cluster collectors | ⬜ | |
