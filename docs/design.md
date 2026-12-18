# Design
- [Design](#design)
  - [Goal](#goal)
  - [Shape](#shape)
  - [Walkthrough](#walkthrough)
  - [Commands](#commands)
  - [Targets](#targets)
  - [Matching](#matching)
  - [Verdicts](#verdicts)
  - [Profiles](#profiles)
  - [Sources](#sources)
  - [Alerts](#alerts)
  - [Claude Usage](#claude-usage)
  - [Security](#security)
  - [Testing](#testing)
  - [Decisions](#decisions)
  - [Roadmap](#roadmap)
  - [Open Questions](#open-questions)

## Goal
Within hours of an exploit becoming public, answer: **does this affect anything I look after?**

- only new vulnerabilities, and old ones whose exploit status changed
- not a backlog scanner: Trivy, Grype and others already do that

## Shape
![smm scan records repos, images, hosts and clusters as an inventory. smm watch polls sources, matches, has Claude judge and checks the answer, then tells Slack or the report](images/how-it-works.svg)

- **CLI**: the product. One Go binary, `smm`
- **`scan` and `watch` are separate**: `watch` needs inventories, the internet and Claude, but no access to your systems
- **skill**: a thin layer for Claude Code, to ask about a verdict in chat. Verdicts always come from `smm`
- **no daemon**: cron or a Kubernetes CronJob runs `smm watch`

## Walkthrough
An invented exploit in nginx's HTTP/3 support, in short. [The full version](walkthrough.md) has what is sent and what comes back at each step.

![Timeline: announced at 02:10, found at 03:00, judged, checked and one Slack message by 03:02, settled at 07:30, fixed at 08:15, and no alert when attacks begin two days later](images/walkthrough.svg)

| Target | nginx | What decides it | Verdict |
| --- | --- | --- | --- |
| public shop | 1.29.4 | in the affected range, HTTP/3 on, UDP 443 public | **affected** |
| Debian server | 1.26.3-3+deb13u4 | Debian's changelog: the fix is in `deb13u4` | **not affected** |
| internal wiki | 1.28.0 | its config wasn't in the inventory | **unknown**, until `smm settle` |
| email script | none | dropped before Claude is asked | - |

## Commands
| Command | Does |
| --- | --- |
| `smm scan [target]` | records what a target runs |
| `smm watch` | one pass: new exploits against every inventory |
| `smm explain <CVE>` | verdict for each target, with the evidence |
| `smm settle <CVE> <target>` | adds the output of a command you ran as evidence, and judges that target again |
| `smm verify <CVE>` | scans again and confirms a fix worked |
| `smm report` | everything found, including what was ruled out and why |
| `smm ack <CVE>` | stops alerts, with a reason and an end date |
| `smm sources list`, `refresh`, `check` | shows sources, proposes changes, finds dead ones |
| `smm auth check` | tests access to each target, warns when it's more than read-only |

- output: terminal, `--json`, `--markdown`, and `--sarif` for code scanning
- exit codes: `0` nothing needs you, `1` something does, `2` couldn't do it

## Targets
| Kind | Collects |
| --- | --- |
| `repo` | lockfiles, Dockerfiles, base images |
| `image` | installed packages with full package versions, runtimes |
| `host` (Linux, local or SSH) | distribution, kernel, loaded modules, CPU features, packages |
| `cluster` (Kubernetes) | running images, node OS and kernel, what's exposed |

- Syft and Trivy find the packages; `smm` doesn't parse lockfiles
- later: Windows hosts, and plug-ins - any command that prints CycloneDX

## Matching
Done in code, before Claude sees anything.

- match on the **product**, not only the version: advisories often list just the supported versions
- drop an exploit when nothing you run contains the product
- drop on version only when the installed package is at or past a fix from the same packager
- if in doubt, keep it

Example: the CVE record for PHP2Shell lists PHP 8.2 to 8.5. PHP 7.3 needed the fix too, and only the package's changelog says so.

## Verdicts
Each one answers four questions, with a quote for every answer:

1. **present** - is it installed, and unfixed?
2. **used** - does it run?
3. **attacker input** - can untrusted data reach it?
4. **exposed** - who can connect to it?

- **affected**, **not affected** or **unknown**
- "not affected" needs a "no" to one of the four, from a trusted source
- code checks every quote; one that isn't in the evidence turns the verdict to "unknown"
- an "unknown" comes with a read-only command; `smm settle` takes its output
- a source that failed is shown as a gap, never as "no exploit"

## Profiles
`~/.config/smm/config.yaml`:

```yaml
profiles:
  personal:
    claude: { config_dir: ~/.claude }
    targets:
      - { kind: cluster, context: homelab }
      - { kind: host, ssh: monitor }
    notify: { slack: keyring }
  work:
    claude: { config_dir: ~/.claude-work, daily_limit: 100 }
    targets:
      - { kind: repo, path: ~/work/shop, source_access: true }
      - { kind: image, ref: registry.example.com/shop:latest }
```

- a profile has its own Claude login, targets, sources, history and alerts
- every run uses one profile; nothing is shared between them
- `source_access` lets Claude read a repo's code. Off unless set
- **credentials**: existing ones by name - kubeconfig contexts, SSH config, AWS profiles, git. The system keyring only for what has no other home, such as a Slack webhook

## Sources
| Kind | Built in |
| --- | --- |
| vulnerabilities | CVE list, OSV, GitHub advisories, Kubernetes CVE feed |
| exploit status | CISA KEV, CISA's "exploitation" field in the CVE list, public exploits |
| fixes | distribution security trackers, package changelogs, vendor advisories |

- each profile can add, turn off or change sources
- `smm sources refresh`: Claude looks for gaps against your inventory and proposes changes as a diff. You approve them
- `smm sources check`: finds sources that stopped updating or changed format. No Claude
- **trust**: an unofficial source can start an investigation, but can't make something "not affected"

## Alerts
Slack, from `smm watch` only, and only when there's something for a person to do:

- an exploit is public, and you're affected or it can't be ruled out
- a fix is out for something you only worked around
- `smm` itself needs you: an expired login, a dead source

Also:
- again only when something changes: first exploit, first attacks, a fix, another target
- an alert has the verdict and the target's name; the evidence stays in `smm report`
- `watch` can ping an uptime monitor after each pass, so it's noticed when it stops

## Claude Usage
See [How Claude is used](claude.md).

- through the user's own, unmodified Claude Code; `smm` never sees the login
- `daily_limit`: 200 verdicts a day for each profile, most urgent first
- at that limit or the plan's: still alerts, marked "not analysed", and catches up later

## Security
- advisories and exploit write-ups are untrusted: Claude reads them with no tools, so a hidden instruction has nothing to use
- an inventory is a list of weak spots: private files, never in git or logs
- commands that settle an "unknown" are shown, not run: you run them and pass the output to `smm settle`
- the public container image doesn't include Claude Code; users add their own

## Testing
- **replay** past exploits hour by hour, with only what was public then: PHP2Shell, Java4Shell, NemesIIS, Dirty Wrap
- against sample systems with known answers: affected, fixed, not installed, can't tell
- advisories with hidden instructions
- the same cases through other scanners, with the scores published
- **pass**: no false "not affected", and an alert within two hours of a public exploit

## Decisions
| Decision | Why |
| --- | --- |
| CLI, not a web app | nothing to host, no central list of weak spots; `--json` leaves the door open |
| no agent in the cluster | it would read untrusted text while holding cluster access |
| reports only | a wrong verdict costs a look, not an outage |
| Claude Code, not the API | uses a plan people already have; one integration covers every way to log in |
| "unknown" is a verdict | a false "you're safe" is the worst result |
| sources change only with approval | a bad site can't get itself trusted |

## Roadmap
| | Step | Done when |
| --- | --- | --- |
| ⬜ | **1. `scan`, `explain` and `settle`** for repos, images and Linux hosts | right on PHP2Shell, Java4Shell and Dirty Wrap |
| ⬜ | **2. `watch`**, sources, history, Slack, `report`, `ack` | a replayed exploit alerts within two hours, once |
| ⬜ | **3. Kubernetes clusters**, `verify`, the CronJob | runs in a cluster for a week unattended |
| ⬜ | **4. `sources refresh`, the skill, 1.0** | test scores published |
| ⬜ | later: Windows hosts, plug-ins | |

Step 1 also adds CI, releases, Renovate and their badges.

## Open Questions
- how `watch` gets inventories from several machines: a shared folder, a bucket or a push
- how to measure "public exploit" without trusting every GitHub repo that names a CVE
