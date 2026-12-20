# Design
- [Design](#design)
  - [The Parts](#the-parts)
  - [How a Verdict Is Made](#how-a-verdict-is-made)
  - [Walkthrough](#walkthrough)
  - [Commands](#commands)
  - [Local CLI](#local-cli)
  - [Server](#server)
  - [Collectors](#collectors)
  - [Matching](#matching)
  - [Investigator](#investigator)
  - [Assessor](#assessor)
  - [Alerts](#alerts)
  - [Security](#security)
  - [Testing](#testing)
  - [Decisions](#decisions)

What it has to do is in the [requirements](01-requirements.md). This is how. The numbers behind it are in the [measurements](measurements.md).

## The Parts
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/architecture-dark.svg">
  <img alt="Collectors report facts to the server. The investigator builds case files from public sources. The assessor compares the two. The server alerts Slack and answers the CLI" src="images/architecture-light.svg">
</picture>

| Part | Does | Knows about your systems | Reads the internet |
| --- | --- | --- | --- |
| **Collector** | reports what a system runs | its own only | no |
| **Investigator** | builds a case file on each vulnerability | no | yes |
| **Assessor** | compares the two and gives a verdict | one at a time | no |
| **Server** | connects them, keeps the records, alerts | yes | the CVE list only |
| **CLI** | shows results or does all of it on your laptop | what you point it at | yes |

- one program, `smm`, plays every part
- in a cluster, the server, investigator and assessor are separate pods. In the CLI they're steps in one run
- no part both reads untrusted pages and can reach your systems. The CLI is the exception, as it runs as you

## How a Verdict Is Made
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/how-it-works-dark.svg">
  <img alt="Collect what you run, match new CVEs by name, investigate, assess, check the answer, tell you" src="images/how-it-works-light.svg">
</picture>

1. **Collect**: packages, kernel, modules, what's exposed
2. **Match**: code compares every new CVE with the names of what you run
3. **Investigate**: a case file for each match: exploits, conditions, fixes, workarounds
4. **Assess**: Claude compares the case file with one system's facts
5. **Check**: code confirms every quote is real and from the right kind of source
6. **Tell**: in the terminal or Slack

[How Claude is used](claude.md) has the details.

## Walkthrough
An invented vulnerability in nginx's HTTP/3 support, in short. [The full version](walkthrough.md) shows what is sent and what comes back.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/walkthrough-dark.svg">
  <img alt="Timeline of the invented vulnerability, from publication at 02:10 to the fix at 08:15" src="images/walkthrough-light.svg">
</picture>

| System | nginx | What decides it | Verdict |
| --- | --- | --- | --- |
| shop | 1.29.4 | in the affected range, HTTP/3 on, open to the internet | **affected** |
| monitor | 1.26.3-3+deb13u4 | Debian's changelog: the fix is in `deb13u4` | **not affected** |
| wiki | 1.28.0 | its settings are in a Secret, which collectors can't read | **not sure**, until you look |
| mailer | none | dropped by code | - |

## Commands
| Command | Does |
| --- | --- |
| `smm status` | shows what needs you, from the checks so far |
| `smm check` | looks for new vulnerabilities that affect you |
| `smm explain <CVE>` | checks one CVE in detail. Run it again after a fix |
| `smm history [CVE]` | shows past ones or the story of one. `--evidence` adds what its verdicts rest on |
| `smm mute <CVE>` | hides something you've [dealt with](#mute) until it changes. `smm unmute` shows it again |
| `smm sources` | shows where information about vulnerabilities comes from. `suggest` finds [GitHub projects](#following-github-projects) worth following |
| `smm config` | shows and changes [settings](configuration.md) |
| `smm doctor` | finds out what's wrong with your setup and says how to fix it. `--redact` hides names, for bug reports |
| `smm login <server>` | connects the CLI to a server |
| `smm upload <file>` | sends the server a package list |
| `smm server` | runs the server, invites collectors and lists them |
| `smm collector` | joins a server and reports to it |

- exit codes: `0` nothing needs you, `1` something does, `2` couldn't do it
- for `check` and `status` that means urgent or soon. They give `2` when something wasn't assessed, a system was down or the last check is over a day old

## Local CLI
- uses the logins you already have: SSH config and agent, kubeconfig, registry and git logins. It stores none of them
- `smm check` does every step in one go. With a server it asks the server instead
- a system can also be named on the spot: `local`, `ssh:web1`, `k8s:homelab`, `./folder` or an image

### Check
`smm check` is for every day, such as from cron. It covers all of your systems:

1. read them, with every CVE that came out since each was last checked
2. match. What's past the fix is dropped, but **written down** so that it can be checked later
3. build a case file and settle what the distribution has answered
4. assess the rest. Only what would be an alert has the web searched and is assessed again

- **once for each piece of software**: a fault in curl can be in fifty containers of a dozen versions, which is one upgrade. The one that's easiest to reach is assessed. If it's affected or not sure, the others are taken to be the same and say so. "Not affected" is never passed on
- **nothing is missed by being off**: each system has its own place, so one that was down is caught up when it's back. Over 60 days is too long, so it says what it skipped
- **late news counts**: for two weeks after a CVE comes out it looks again for whoever lists it. An old one that CISA adds to its list of attacks is new
- **looked at again** when a package changes, the record does, an exploit turns up or the distribution has a fix
- **also looked at again when `smm` itself gets better**. Each verdict is stored with the version of the rules that produced it. After an update that changes the rules, the next check judges the open vulnerabilities again, starting with the most urgent. It does up to 150 at a time and says how many are left. If you've set a [limit](configuration.md#settings) on how many questions it can ask Claude, half of that is kept for new vulnerabilities. You're only told about those that turn out to be worse
- **the Linux kernel** is one line for each kernel, with the version that has every fix. Only faults that somebody can exploit get a verdict of their own
- **if Claude can't answer**, such as when your allowance or a limit you've set is used up, the rest is listed as not assessed and done next time
- stopping it loses nothing: each verdict is kept as it's made

Each morning on Linux, with a systemd timer: [an example](configuration.md#running-a-check-every-morning).

`smm status` shows what's open, grouped by software. `smm history <CVE>` shows when it was published, found, assessed and fixed. Both only read `~/.local/state/smm/<profile>/smm.db`, which nobody else can open.

### Mute
`smm mute <CVE|software> [system...]` is for what you've dealt with for now, such as by turning off the part with the fault:

- it covers what's open at that moment. A new CVE in the same software still shows and so does the same one on another system
- **it comes back by itself**, saying why, when:
  - the distribution has a fix
  - it gets worse: more urgent, a likelier exploit or **not sure** that became **affected**
  - no distribution has a fix and the CVE's record changes, as that's where one would show
  - the time is up: `--for 14d`, `--until 2031-03-01` or the longest there is, 90 days
- once it's back it stays, even if things go back to how they were
- it can't see that a vendor put out a new image. The time limit is for that
- `smm status` always says how many are muted and `--all` lists them. In SARIF they're marked as suppressed, as leaving them out would look like a fix

### Explain
`smm explain <CVE> [system...]` goes through every step for one CVE:

1. read the systems and the public sources, side by side. Neither learns about the other
2. match. **Nothing is dropped for looking fixed**, as it is when thousands are checked: somebody asked, so they get to see why
3. settle what the distribution has already answered. If that's everything it takes a second
4. search the web, then assess the rest. Systems with the same facts are assessed once

- the first time, it learns what your packages are called. That takes about a minute
- `--evidence` shows the quotes behind each verdict, `--json` gives everything
- a system that couldn't be read is listed and the exit code is never `0`
- **when it's not sure**, it first answers Claude's question from what it already read: a kernel module, a CPU feature, a program, a port. Only then does it offer to look:

```
?  wiki  not sure
   Can't see if HTTP/3 is on.

Check nginx's listen setting on wiki now? This only reads it. [Y/n]
```

- it runs one of the [fixed checks](#fixed-checks), never a command Claude wrote
- for a repo that doesn't say which version it installs, it asks which image is built from it
- with a server, the CLI can look with your own logins and send the server the answer. This helps where a collector isn't allowed to look

## Server
| Pod | Job | Can reach |
| --- | --- | --- |
| **server** | takes facts, matches, checks answers, alerts, answers the CLI | the CVE list, Slack |
| **investigator** | builds case files | public sources, Claude |
| **assessor** | gives verdicts | Claude only |

- installed together by one Helm chart. Data is SQLite on a volume
- the server asks the investigator by CVE number only, never why
- the Claude login is in the investigator's and assessor's pods, not the server's
- collectors and the CLI reach the server over HTTPS, so it needs one address they can all get to
- **what sets it off**: the hourly run, a collector reporting a change or an answer from you. Each adds a job to a queue in the database, so nothing is lost if the server restarts
- **if it's down**: collectors keep their latest facts and send them later. The server catches up on what it missed
- **high availability (later)**: two or more copies, Postgres in place of SQLite and a Kubernetes lease so only one looks for news. No Raft: the database does that job
- it pings an outside monitor every hour, so you find out if it dies

## Collectors
### Joining
1. `smm server invite monitor` prints a code that works once, for an hour
2. `smm collector join <server> <code>` on the machine
3. the collector makes its own key. The server remembers it and the code stops working

- cluster nodes come and go, so node collectors join with their Kubernetes service account
- a collector that's silent for a day is an alert. `smm server remove` forgets it

### Where They Go
| Place | Collector | Access it needs |
| --- | --- | --- |
| server or VM | one service (`.deb`, `.rpm` or container) | its own user, not root |
| machine running Docker | the same, plus `--docker` | root, as reading Docker needs it. Off unless you ask |
| cluster | one (Helm chart) | reads workloads and ConfigMaps, never Secrets |
| cluster node | one on each (same chart) | none: an ordinary container can see the kernel, modules and CPU |
| CI, serverless, anything else | none | `smm upload` a package list |

- packages in cluster images: from Trivy Operator's reports when it's installed, otherwise from the registry with a pull-only login

### Repos and Images
[Syft](https://github.com/anchore/syft) lists the packages, run as a separate program: it needs about 250 MB of memory, too much to build into a collector. `smm` adds what it leaves out:

| Syft doesn't | So `smm` |
| --- | --- |
| include development packages from npm, unless asked. It leaves out Composer's altogether | asks, or reads them itself. They're marked as development only |
| see packages a Dockerfile installs, as nothing is installed yet | reads the install commands. With no version given, it says so |
| say who built a package. nginx.org's own looks like Debian's | adds the packager's name |
| skip old builds that git ignores | leaves out files that aren't part of the repo |
| run from a safe place. A `.syft.yaml` in the repo could hide packages | runs it in an empty folder |

- **the image itself counts as a package**, by its name and tag. Its main program is often missing from the list: Traefik's doesn't name Traefik
- an image also gives its C library, start command, ports and a short list of settings that matter
- passwords and tokens are removed before anything is kept
- **gaps** are named, such as a `package.json` with no lockfile. Finding nothing never means there's nothing
- images named in Kubernetes or Compose files aren't read from the repo. The cluster's collector sees what's really running

### Machines
One [script](../internal/collect/machine.sh) reads a Linux machine. The CLI runs it locally or sends it over SSH, with your own `ssh` command and config. A collector runs the same one.

- it only reads and needs no root. Nothing is installed or left behind
- it gives the packages with who built them, the kernel that's running, its modules, the CPU's features, programs running and ports open
- **programs by name only**: their arguments can hold passwords
- **the running kernel, not the newest**: a fix that's installed does nothing until the machine restarts
- **a module** is loaded, built in, could be loaded, refused or has no hardware to load for. Only the last two are safe by themselves
- **refused** means by the kernel itself, with `module_blacklist=` on its command line or `modules_disabled`. That can't be undone without a restart, so a fault that's only in refused modules is **not affected**. It's looked at again once the block is gone
- **a block that didn't work is named**: a module can be loaded even though `modprobe.d` forbids it. This happened on a real machine, where the block was undone by a restart
- an answer that's cut short is an error, never a machine with less on it
- gaps: containers it runs, programs installed by hand, what it wasn't allowed to read

### Clusters
Read with your own `kubectl`, always with a named context. It asks for pods, Services, nodes, routes, network policies, Trivy Operator's package lists and the [settings of a few well-known programs](#settings-of-programs-in-a-cluster). Never for Secrets.

- one system for each different container, one for each kind of node and one for the control plane
- **sidecars count**: Kubernetes lists them as init containers, so they're easy to miss
- **packages** come from Trivy Operator. If a container has no list of its own, another one with the same image will do. Reading images without the operator comes in [step 3.2](04-roadmap.md#phase-3---cluster-collectors)
- **who can reach it**: routes, LoadBalancer addresses (public or private), ports open on the node, network policies
- **from the internet or only from its own network**: the names that routes answer to are looked up in DNS, from where `smm` runs. If they all have private addresses, being affected is **soon** and not **urgent**, unless an exploit is likely or confirmed. A name that can't be looked up leaves it open
- **what stays behind**: web addresses, private registry names and the values of environment variables. They say nothing about a fault
- **tunnels aren't seen**: something reached through a Cloudflare tunnel or a VPN looks internal. So the absence of a route is never given as proof
- gaps: containers with no package list. Kernel modules and CPU features, which need the collector on each node

#### Settings of Programs in a Cluster
Many vulnerabilities only matter when an optional feature is turned on. If `smm` can't see whether it is, the best it can say is **not sure**, even when the feature is off. So for a few programs that are common in clusters and keep their settings in a known place, it reads the ones that vulnerabilities most often depend on:

| Program | What it is | Where `smm` looks | What it reads |
| --- | --- | --- | --- |
| **Argo CD** | installs software on a cluster from Git | the `argocd-cm` and `argocd-cmd-params-cm` ConfigMaps | optional features, such as the status badge, proxy extensions and the options given to Kustomize |
| **Cilium** | the cluster's network | the `cilium-config` ConfigMap | which features are on, such as encryption, ingress and network policies |
| **CoreDNS** | looks up names inside the cluster | its configuration file, called the Corefile | which plugins it uses and which protocols it answers on |
| **Traefik** | passes requests from outside to the right service | its start options | whether those are its whole configuration, as well as the kinds of middleware in the cluster |

A ConfigMap is where Kubernetes keeps ordinary settings, as opposed to a Secret, which is for passwords. People do sometimes put private values in one, so `smm` only passes on settings from a [fixed list](../internal/collect/settings.go). For some of them, such as login providers, it only says that they're set and never what to.

Two rules keep this from hiding a real vulnerability:

- **A setting that isn't on the list is unknown.** The evidence says so, because otherwise its absence could be mistaken for it being turned off.
- **A verdict lasts only as long as the settings it was based on.** If one of them changes, the next check looks at that vulnerability again, even if it had been ruled out months ago.

### What They Send
- facts, once a day and when something changes
- answers to the server's questions. A collector picks these up itself: the server can't connect to it

### Fixed Checks
| Check | Answers |
| --- | --- |
| `package_version` | which version is installed |
| `setting` | one named setting of a known program, such as nginx's `listen` lines |
| `kernel_module` | is it loaded |
| `process_running` | is it running |
| `listening_port` | is the port open |
| `cpu_feature` | does the CPU have it |

- the list is built into the collector, so a hacked server can't ask for more
- `setting` works for Apache, BIND, HAProxy, MySQL, nginx, PHP, PostgreSQL, Redis, Samba and sshd. It only opens their usual files and gives the matching lines, with passwords removed. It refuses a setting whose name suggests a password or a user
- if a setting isn't there, it says which files it looked in and which others they include, never that it's off

## Matching
About 700 CVEs are published a day. About 33 name something in one real setup: see the [measurements](measurements.md#matching). It's all code, so checking a month of them takes seconds.

- **names**: Claude gives each package the names a CVE might use, once, then they're kept
  - **same**: the same software, such as OpenSSL for `libssl3`
  - **part of**: a larger product it's in, such as Firefox for NSS. That only counts if the record mentions NSS
  - it's asked twice and both answers are kept, as a name left out means silence. Common programs such as PHP and Node are built in
  - libraries from npm, PyPI and others go by their own name or their repo's: `node-tar` is `tar`
  - Go projects with a domain of their own are asked about, such as `helm.sh/helm`. Only known public domains: yours stay here
  - names of images from a private registry are never sent
- **lists**: Debian's and Alpine's whole lists, plus reviewed advisories, say which packages a CVE is in. That finds what names can't, such as urllib3 inside pip, but only once somebody has looked. So names come first and lists catch the rest
- **what counts as a match**
  - a vendor alone doesn't, nor does a general word such as "hub", unless the vendor is right too
  - plugins for WordPress, Jenkins and others only match by their whole name. They're called things like "Spin Wheel"
  - Red Hat's records match by package, not by "Red Hat Enterprise Linux"
- **no filter on rating**: one in five exploited CVEs wasn't rated high when published
- **dropped for its version** only when it's at or past every fix the record lists. "Affected up to the latest" isn't a fix. Nor is a vague "before 8.2" when 8.2.2637 is installed. Nor is a fix whose number starts differently, which may be the version of something bundled

A missed name means silence, so:
- known pairs of package and record are tested on every change
- what other scanners find is [checked for misses](measurements.md#looking-back). Expect about 94% on a new system, with Java the weakest

### The Linux Kernel
A thousand can arrive in a day, so the question is how far behind a kernel is, not what each one does. Code answers it from the files and versions in each record:

- **fixed** in this version of its own series or the fault came later
- **no hardware**: only in drivers that aren't loaded
- **open**: everything else, with the version that has every fix

- a module that isn't loaded still counts as open, even if `modprobe` is told not to load it. One that the kernel refuses doesn't
- kernels from Red Hat, Ubuntu and others carry extra fixes (and extra faults) under an old number. Upstream's versions say nothing about them, so their own trackers have to

## Investigator
Builds a **case file** for each match. It's given the CVE number and nothing else.

### Case Files
| Part | From |
| --- | --- |
| which versions each distribution fixed | Debian, Ubuntu, Alpine, Wolfi, Red Hat (also for Rocky and Alma) and SUSE |
| the vendor's own words | the advisory that the CVE record links to |
| affected versions of libraries | GitHub's reviewed advisories, through OSV |
| vulnerabilities without a CVE number | GitHub's list of reviewed advisories and the advisories of [projects you follow](#following-github-projects) |
| conditions and workarounds | the same, then web pages |
| exploit status | CISA, Nuclei, Metasploit, Exploit-DB, GitHub repos, then web pages |

- every item has its source, a date and how far that source is trusted
- sources are asked by CVE number or the whole list is fetched. Asking "what's wrong with nginx 1.29?" would tell them what you run. The one exception is the [GitHub projects you follow](#following-github-projects), which have to be asked for by name
- **a source that can't be read is a gap**, shown with the verdict. So is a list that has changed its form. Neither is taken for "nothing found"
- other distributions, such as Photon and Amazon Linux, have no source yet, so code never settles those
- no page yet from a distribution means it hasn't looked, never "not affected"
- the case file is updated when a source changes. That can change a verdict

### Following GitHub Projects
When the people behind a piece of software find a vulnerability in it, they usually publish a security advisory, which is a notice saying what's wrong, which versions are affected and how to fix it. Many projects publish theirs on their own GitHub page. The vulnerability may also be given a CVE number and added to the public CVE list but that's a separate step and it often doesn't happen. In one real setup, about half of the advisories published in a year [never got a CVE number](measurements.md#security-advisories-without-a-cve-number).

A tool that only reads the CVE list never sees those advisories, so `smm` can read them straight from the projects you choose to follow. Each one has an identifier starting with `GHSA`, short for GitHub Security Advisory. `smm` uses it in the places where you'd normally see a CVE number.

#### Choosing Which Projects to Follow
You can follow a project yourself with `smm sources add` but you'd first have to know which GitHub project each piece of your software comes from. `smm sources suggest` works that out for you:

1. It reads your systems to see what they run. Programs written in Go usually contain the address of their own GitHub project, so `smm` can read it from there.
2. For the other public container images and programs, it sends their names to Claude, which searches the web for the project behind each one. Names of images from a private registry are never sent.
3. It reads the advisories of every project found. This is ordinary code and it also catches mistakes, because a project that doesn't exist is dropped.
4. It asks whether you want to follow each project that has published at least one advisory without a CVE number in the last year. If you answer "never", it remembers and won't suggest that project again.

You have to agree to each project because following one tells GitHub something about what you run. `smm` normally avoids this by asking its sources about a CVE number or by downloading a whole list but a project's advisories can only be requested by the project's name. GitHub learns no more than it would if you visited the same pages in a browser. Running `smm sources suggest` makes the same kind of request for every project it finds, before it asks you about any of them. If you don't want that, add the projects you need with `smm sources add` instead.

#### How These Advisories Are Handled
An advisory goes through the same steps as a CVE. It's matched with what you run and assessed, after which you can look it up with `smm explain` and `smm history` or hide it with `smm mute`. A few things work differently:

- **Old advisories count too.** For CVEs, `smm` concentrates on what's new. For a project you follow, it looks at the newest 100 advisories whatever their age, because nothing else would have told you about an old one that still affects you. Most of them are already fixed in the version you run, so ordinary code rules those out by comparing versions. It's more careful when the only version it has comes from an image's name, because some images have a numbering of their own.
- **A project's images are treated as one piece of software.** Harbor, for example, is a container registry made up of several images that are upgraded together. They get one entry between them instead of one each.
- **Code that's reused in another program doesn't cause an alert by itself.** Prometheus, a monitoring system, contains some code from its companion program Alertmanager but doesn't run Alertmanager's server. If the vulnerability seems to be in a part that isn't there, the verdict is **not sure** and it's listed as something that can wait. The same rule applies to [packages that are split into parts](#parts).
- **There's less evidence to work with.** The public lists of exploits and the records kept by Linux distributions are organised by CVE number, so they can't say anything about these advisories. `smm` relies on what the project says and searches the web for anything that would lead to an alert.
- **A CVE number takes over.** If an advisory is given one later, `smm` closes the entry for the advisory and continues with the CVE.

`smm` can only follow projects on GitHub at the moment. A company that publishes advisories on its own website isn't covered unless they also get a CVE number.

### Settled Without Claude
If the system's own distribution says it's fixed or not affected, code gives the verdict. It has to be sure, so all of this must hold:

- it's about the same release of the same distribution
- the package is the distribution's own build. nginx.org's 1.29.3 looks newer than Debian's fix in 1.26.3, but doesn't have it
- the installed version is at or past **every** fix listed for that release, as one release can carry two versions
- versions are compared the way `dpkg`, `rpm` and `apk` do it, with the source package's version where that's different

Anything else goes to the assessor, with what the distribution said.

### Searching the Web
Only for what would alert, as it takes two more Claude calls:

1. Claude **searches**, with no other tool. It gives up to 8 addresses
2. code **fetches** them, plus the vendor's. Public `https` addresses only, so a page can't point it at your network
3. Claude **reads** them with no tools and picks out quotes
4. code **checks** that each quote is on its page and that the page names this CVE

### How Far a Source Is Trusted
It depends on the address, never on what a page says about itself.

| Trust | Who | Can support "not affected" |
| --- | --- | --- |
| **vendor** | whoever the CVE record names. Also a project's own advisories and releases on GitHub | yes |
| **distribution** | the six above, for their own packages | yes |
| **government** | CISA and its equals | no |
| **research** | a list of security firms | no |
| **unofficial** | everyone else | no |

- issues, forums, wikis and bug trackers are unofficial, even on the vendor's site: anyone can write there

### Exploit Status
| Status | Needs | Effect |
| --- | --- | --- |
| **claimed** | one repo, blog or post | shown, nothing more |
| **likely** | a test in a maintained collection or two independent sources | raises the urgency |
| **confirmed** | the vendor, CISA or a security firm that has seen attacks | urgent |

- passed on at once. Waiting for two sources to agree takes about six days

Two sources count as one when:
- they're on the same site or by the same user of a shared one
- one credits the other or both credit a third
- one doesn't say where it got it while there's another that it could be repeating
- both are repos on GitHub. Nobody checks those and most are copies, so a hundred still count as one

### Catching Up
- the CVE list publishes a set of changes each day, so after time off `smm` reads every day since
- if a day is missing it says so and tries again, instead of skipping it

## Assessor
Each verdict answers four questions, with a quote for each:

1. **present**: is it installed and unfixed?
2. **used**: does it run?
3. **attacker input**: can untrusted data reach it?
4. **exposed**: who can connect to it?

It also says what an attacker would gain: **control**, **data**, **disruption** or **little**.

- **unrelated** is a fourth verdict: the CVE is in different software with a similar name, such as Nginx Proxy Manager and nginx. A rebuild, a fork or another vendor's build is never unrelated
- "not affected" needs a "no" to one of the four. It has to quote both a fact about the system and the vendor's or distribution's document that makes the fact matter
- a version in the affected range is **affected** unless something shows that package has the fix. A wrong "affected" costs a look
- **evidence that points away from the system**, such as the faulty part not being installed, is "not sure" with no alert unless there's an exploit. See [when a vulnerability is unlikely to affect you](#when-a-vulnerability-is-unlikely-to-affect-you)
- a workaround counts only once the vendor or distribution says it works, however sound it looks
- who can reach the system sets the urgency, not the verdict
- a quote that isn't in the evidence makes it "not sure"
- a source that failed is shown as a gap, never as "no exploit"
- systems with exactly the same facts share one verdict
- each verdict is kept with its evidence, Claude's answer and the model used

### Parts
Distributions split one source into many packages and name all of them when one has a fault. So a Kerberos client library gets every fault of the server.

- collectors list everything installed from the same source or with the same word in its name
- if the vendor places the fault in a part that isn't on the list, the verdict says so and nobody is woken
- **it's never "not affected"**, as names don't say where code is. SUSE has a package called `qemu-block-dmg` for DMG images, but `qemu-img` can read them without it. Alpine's client library for Kerberos includes the admin server's
- code holds to that: an answer that rests on the list can't clear anything, whatever Claude says
- a repo gets no list, as a Dockerfile doesn't name everything that ends up installed

### When a Vulnerability Is Unlikely to Affect You
**Not sure** covers two very different situations. Sometimes information is missing, so you may well be affected and should look into it. At other times the evidence points away from your system but falls short of proof. A morning list that mixes the two soon gets ignored, so `smm` treats the second kind as **unlikely**. The verdict is still **not sure** and you can see it with `smm status --all` but it isn't shown as something that needs you.

There are three reasons for calling something unlikely:

| Reason | Example |
| --- | --- |
| the faulty **part** isn't there | the problem is in a Gitea server and the system only has a library that talks to one |
| it needs a different **platform** | the problem is in a graphics driver for Android devices and the system is an ordinary server |
| it needs an **option** that's visibly off | the problem is in one of Traefik's providers and the system's start command lists the ones in use without it |

A mistake here would hide a real vulnerability, so the reason has to be a fact about that system. Ordinary code checks that Claude has quoted the fact and a vendor's or distribution's document that shows why it matters. These reasons are never accepted:

- **Nobody looked.** An option being off by default says nothing about how your system is set up.
- **The version isn't listed.** CVE records often leave out versions that are affected. The record for PHP2Shell, one of the [test cases](../testdata/replay/README.md), never mentions PHP 7.3 even though it was vulnerable.
- **It isn't running at the moment.** It could be started later, possibly by the attacker.

You're still told if an exploit is likely or confirmed, whatever the reason. The [measurements](measurements.md#hiding-what-probably-doesnt-matter) show how this was tested.

## Alerts
Slack, from the server. Being affected is enough: it doesn't wait for an exploit.

| Urgency | When | Slack |
| --- | --- | --- |
| **urgent** | affected, attackers can reach it and would gain control or data | at once, even at night |
| **urgent** | affected, with a likely or confirmed exploit | at once, even at night |
| **soon** | affected and would gain control or data, but hard to reach | the morning's message |
| **soon** | not sure, with control or data at stake or a likely or confirmed exploit | the morning's message |
| **later** | anything else. Also a part that doesn't seem to be installed, with no likely exploit | none: it's in `smm status` |

- **urgent**: one message for each piece of software, with all its vulnerabilities and the version that fixes them
- **soon**: one message a morning, for everything new since the last
- a second message only if it becomes more urgent or a fix arrives for something that had none
- also when `smm` needs you: a silent collector, a dead source, a Claude login about to end
- each message ends with the command to run: `smm explain <CVE>`

## Security
| Risk | What stops it |
| --- | --- |
| a page with hidden instructions for Claude | the investigator can't reach your systems or name them. The assessor has no tools. Code checks the answer |
| a poisoned source | it can cause a false alarm, never a false "not affected" |
| a hacked server controlling your systems | collectors only connect out and only know the fixed checks |
| a hacked system lying | its facts are treated as untrusted and only affect its own verdict |
| passwords in settings | collectors send matching lines only, with secrets removed |
| someone reading the server's data | it lists your weak spots: private storage, a login for the CLI, never in logs |
| a bad `smm` release on every machine | signed releases. The server says when a collector is old but never updates it |

## Testing
- **replay**: past vulnerabilities, hour by hour, with only what was public at the time. The [cases](../testdata/replay/README.md) are in the repo
- **parts**: a fault in a part that's missing and traps where it only looks missing. The [cases](../testdata/parts/README.md)
- **names**: known pairs of package and CVE record, all of which must match
- **hostile**: pages and settings with hidden instructions
- **compared**: the same cases through other scanners, with the scores published

## Decisions
| Decision | Why |
| --- | --- |
| Go, one program for every part | a single file to install, small enough for a collector, with good Kubernetes libraries |
| local CLI first | useful alone. Shows whether the verdicts are good before building the rest |
| a separate investigator | the part that reads untrusted pages never learns what you run |
| match what you run first, not what's serious | 33 a day to look at in place of 452. Nothing is lost to a wrong rating |
| alert on being affected, not on an exploit | half of exploited CVEs show no sign of it in the first day |
| group alerts by software | one upgrade fixes many. 14 messages in a real week in place of 100 |
| grade exploits, don't wait for proof | proof takes about six days |
| collectors, not stored logins | nothing holds the keys to everything. Works behind firewalls |
| fixed checks, not commands | two-way contact can't become remote control |
| Claude Code, not the API | uses a plan people already have. Any way of logging in works |
| "not sure" is a verdict | a false "you're safe" is the worst result |
| a job queue in the database, not NATS or Kafka | a few messages a day from each collector. A broker is one more thing to run, secure and keep up |
| SQLite first | one copy is enough: a few minutes off costs little |
| no web UI | one less thing to host and secure |
