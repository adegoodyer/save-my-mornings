# Design
- [Design](#design)
  - [The Three Parts](#the-three-parts)
  - [How a Verdict Is Made](#how-a-verdict-is-made)
  - [Walkthrough](#walkthrough)
  - [Commands](#commands)
  - [Local CLI](#local-cli)
  - [Hub](#hub)
  - [Scouts](#scouts)
  - [Matching](#matching)
  - [Verdicts](#verdicts)
  - [Sources](#sources)
  - [Alerts](#alerts)
  - [Security](#security)
  - [Testing](#testing)
  - [Decisions](#decisions)

What it has to do is in the [requirements](01-requirements.md). This is how.

## The Three Parts
![Scouts on servers and clusters report facts to the hub. The hub reads exploit sources, asks Claude, alerts Slack and answers the CLI](images/architecture.svg)

| Part | Does | Installed with |
| --- | --- | --- |
| **CLI** | checks your systems from your laptop, or shows what the hub knows | `go install`, release archive |
| **Hub** | gathers facts, finds exploits, asks Claude, alerts | Helm chart |
| **Scouts** | report what a system runs | `.deb`, `.rpm`, container, Helm chart |

- one program, `smm`, plays all three
- the CLI is useful with no hub
- the CLI and scouts never talk to each other, only to the hub

## How a Verdict Is Made
![Collect what you run, read advisories, match, judge, check the answer, tell you](images/how-it-works.svg)

1. **Collect**: packages, kernel, modules, what's exposed
2. **Read**: Claude reads each serious advisory once. It gives names to look for and what else matters, such as "only with HTTP/3 on"
3. **Match**: code drops what you don't run
4. **Judge**: Claude gets the facts for one system and gives a verdict
5. **Check**: code confirms every quote is real and from the right kind of source
6. **Tell**: in the terminal or Slack

The same engine does this in the CLI and the hub. [How Claude is used](claude.md) has the details.

## Walkthrough
An invented exploit in nginx's HTTP/3 support, in short. [The full version](walkthrough.md) shows what is sent and what comes back.

![Timeline of the invented exploit, from the announcement at 02:10 to the fix at 08:15](images/walkthrough.svg)

| System | nginx | What decides it | Verdict |
| --- | --- | --- | --- |
| shop | 1.29.4 | in the affected range, HTTP/3 on, open to the internet | **affected** |
| monitor | 1.26.3-3+deb13u4 | Debian's changelog: the fix is in `deb13u4` | **not affected** |
| wiki | 1.28.0 | its settings are in a Secret, which scouts can't read | **not sure**, until you look |
| mailer | none | dropped by code | - |

## Commands
| Command | Does |
| --- | --- |
| `smm status` | shows what needs you today. Plain `smm` does the same |
| `smm check` | looks for new exploits that affect you |
| `smm explain <CVE>` | checks one CVE in detail. Run it again after a fix |
| `smm history [CVE]` | shows past exploits, or the story of one |
| `smm sources` | shows where exploit news comes from. `suggest` finds more |
| `smm config` | shows and changes [settings](configuration.md) |
| `smm doctor` | finds out what's wrong with your setup. `--redact` hides names, for bug reports |
| `smm login <hub>` | connects the CLI to a hub |
| `smm mute <CVE>` | stops the hub's alerts about a CVE until a date you choose |
| `smm upload <file>` | sends the hub a package list |
| `smm hub` | runs the hub, invites scouts and lists them |
| `smm scout` | joins a hub and reports to it |

- exit codes: `0` nothing needs you, `1` something does, `2` couldn't do it

## Local CLI
- uses the logins you already have: SSH config and agent, kubeconfig, registry and git logins. It stores none of them
- `smm check` collects, finds and judges in one go. With a hub it asks the hub instead
- `smm explain` offers to look when it's not sure:

```
?  wiki   not sure   can't see if HTTP/3 is on

Check the wiki's nginx settings now? This only reads them. [Y/n]
```

- it runs one of the fixed [checks](#scouts), never a command Claude wrote
- with a hub, the CLI can look with your own logins and send the hub the answer. This helps where a scout isn't allowed to look

## Hub
| Piece | Job |
| --- | --- |
| **hub pod** | takes facts, reads sources every hour, matches, checks answers, alerts, answers the CLI |
| **judge pod** | runs Claude Code. Gets one question at a time, sends back the answer |
| **storage** | SQLite on a volume |

- the judge pod can reach Claude and the hub, nothing else. The Claude login is only there
- scouts and the CLI reach the hub over HTTPS, so it needs one address they can all get to
- **what sets it off**: the hourly run, a scout reporting a change or an answer from you. Each adds a job to a queue in the database, so nothing is lost if the hub restarts
- **if it's down**: scouts keep their latest facts and send them later. The hub catches up on exploits it missed
- **high availability (later)**: two or more copies, Postgres in place of SQLite and a Kubernetes lease so only one looks for exploits. No Raft: the database keeps the data in step
- it pings an outside monitor every hour, so you find out if it dies

## Scouts
### Joining
1. `smm hub invite monitor` prints a code that works once, for an hour
2. `smm scout join <hub> <code>` on the server
3. the scout makes its own key. The hub remembers it and the code stops working

- cluster nodes come and go, so node scouts join with their Kubernetes service account
- a scout that's silent for a day is an alert. `smm hub remove` forgets it

### Where They Go
| Place | Scout | Access it needs |
| --- | --- | --- |
| server or VM | one service | its own user, not root |
| server running Docker | the same, plus `--docker` | root, as reading Docker needs it. Off unless you ask |
| cluster | one | reads workloads and ConfigMaps, never Secrets |
| cluster node | one on each | none: an ordinary container can see the kernel, modules and CPU |
| CI, serverless, anything else | none | `smm upload` a package list |

- packages in cluster images: from Trivy Operator's reports when it's installed, otherwise from the registry with a pull-only login

### What They Send
- facts, once a day and when something changes
- answers to the hub's questions. A scout picks these up itself: the hub can't connect to it

### Fixed Checks
| Check | Answers |
| --- | --- |
| `package_version` | which version is installed |
| `setting` | one named setting of a known program, such as nginx's `listen` lines |
| `kernel_module` | is it loaded |
| `process_running` | is it running |
| `listening_port` | is the port open |
| `cpu_feature` | does the CPU have it |

- the list is built into the scout, so a hacked hub can't ask for more
- `setting` knows which files and settings it may read. It sends the matching lines only, with passwords removed

## Matching
- Claude gives short names to look for, such as `php` or `libssl`. Code looks for them anywhere in package, source package and image names
- too broad is fine, because Claude judges what's left. A missed name is not: nobody would know
- dropped for its version only if a trusted source says that package version has the fix

Why short names: asked for full lists, Claude gave over 100 names for PHP and missed `php7.3`. See [what we tried](claude.md#what-we-tried).

Why not versions: the CVE record for PHP2Shell lists PHP 8.2 to 8.5. PHP 7.3 needed the fix too. Only the package's changelog says so.

## Verdicts
Each verdict answers four questions, with a quote for each:

1. **present**: is it installed and unfixed?
2. **used**: does it run?
3. **attacker input**: can untrusted data reach it?
4. **exposed**: who can connect to it?

- "not affected" needs a "no" to one of them, from a trusted source: your systems, the vendor or the distribution
- a quote that isn't in the evidence makes it "not sure"
- a source that failed is shown as a gap, never as "no exploit"
- systems with exactly the same facts share one verdict
- each verdict is kept with its evidence, Claude's answer and the model used

## Sources
| For | Built in |
| --- | --- |
| vulnerabilities | CVE list, OSV, GitHub advisories, Kubernetes CVE feed |
| exploits | CISA KEV, CISA's "exploitation" field in the CVE list, public exploits |
| fixes | distribution security trackers, package changelogs, vendor advisories |

- `smm sources suggest`: Claude looks for gaps, such as "you run Redis, but nothing covers it". You approve each one
- an unofficial source can start a check, but can't support "not affected"
- `smm doctor` finds sources that have stopped updating

### What the Dates Show
How long after the CVE record was published each sign of an exploit appeared:

| | PHP2Shell | Java4Shell | Dirty Wrap |
| --- | --- | --- | --- |
| public repos claiming an exploit | before it | 1 hour | 12 hours |
| CISA's "exploitation" field | 6 days | still "none" after 4 weeks | 1 day |
| CISA KEV | 5 days | not listed | not listed |

- CISA's data is reliable but late, so it can't be the only sign
- repos appear within hours, but anyone can claim an exploit. They can start a check or raise urgency, never settle a verdict

## Alerts
Slack, from the hub, when:

- there's an exploit and you're affected or it's not sure
- a fix arrives for something that had none
- `smm` needs you: a silent scout, a dead source, a Claude login about to end

Each message ends with the command to run: `smm explain <CVE>`.

## Security
| Risk | What stops it |
| --- | --- |
| an advisory with hidden instructions for Claude | Claude has no tools and code checks its answer |
| a hacked hub controlling your systems | scouts only connect out and only know the fixed checks |
| a hacked system lying | its facts are treated as untrusted and only affect its own verdict |
| passwords in settings | scouts send matching lines only, with secrets removed |
| someone reading the hub's data | it lists your weak spots: private storage, a login for the CLI, never in logs |
| a bad `smm` release on every machine | signed releases. The hub says when a scout is old but never updates it |

## Testing
- **replay**: past exploits, hour by hour, with only what was public at the time. The [cases](../testdata/replay/README.md) are in the repo
- **cases**: PHP2Shell, Java4Shell, Dirty Wrap and NemesIIS, on sample systems that are affected, fixed, without it or impossible to tell
- **hostile**: advisories and settings with hidden instructions
- **compared**: the same cases through other scanners, with the scores published

## Decisions
| Decision | Why |
| --- | --- |
| Go, one program for all three parts | a single file to install, small enough for a scout, with good Kubernetes libraries |
| local CLI first | useful alone. Shows whether the verdicts are good before building the rest |
| scouts, not stored logins | nothing holds the keys to everything. Works behind firewalls |
| fixed checks, not commands | two-way contact can't become remote control |
| Claude reads serious advisories before matching | code alone would miss names nobody thought of |
| judge at publication, alert at exploit | the answer is ready when the exploit arrives |
| Claude Code, not the API | uses a plan people already have. Any way of logging in works |
| "not sure" is a verdict | a false "you're safe" is the worst result |
| a job queue in the database, not NATS or Kafka | a few messages a day from each scout. A broker is one more thing to run, secure and keep up |
| SQLite first | one copy is enough: a few minutes off costs little |
| no web UI | one less thing to host and secure |
