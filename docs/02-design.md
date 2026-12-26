# Design
- [Design](#design)
  - [How a Vulnerability Becomes a Verdict](#how-a-vulnerability-becomes-a-verdict)
  - [What smm Keeps](#what-smm-keeps)
    - [Where Things Are Kept](#where-things-are-kept)
    - [The Database](#the-database)
    - [The Settings](#the-settings)
  - [The Commands](#the-commands)
    - [Checking Every Day](#checking-every-day)
    - [Hiding Something You've Dealt With](#hiding-something-youve-dealt-with)
    - [Checking One Vulnerability](#checking-one-vulnerability)
  - [Finding Out What You Run](#finding-out-what-you-run)
    - [Repositories and Images](#repositories-and-images)
    - [Linux Machines](#linux-machines)
    - [Kubernetes Clusters](#kubernetes-clusters)
    - [Settings of Programs in a Cluster](#settings-of-programs-in-a-cluster)
    - [Fixed Checks](#fixed-checks)
  - [Matching](#matching)
    - [The Linux Kernel](#the-linux-kernel)
  - [Researching a Vulnerability](#researching-a-vulnerability)
    - [What Goes Into a Case File](#what-goes-into-a-case-file)
    - [Following GitHub Projects](#following-github-projects)
    - [Searching the Web](#searching-the-web)
    - [How Far a Source Is Trusted](#how-far-a-source-is-trusted)
    - [Exploit Status](#exploit-status)
  - [Reaching a Verdict](#reaching-a-verdict)
    - [When the Distribution Already Has the Answer](#when-the-distribution-already-has-the-answer)
    - [When Claude Is Asked](#when-claude-is-asked)
    - [When Only Part of the Software Is Installed](#when-only-part-of-the-software-is-installed)
    - [When a Vulnerability Is Unlikely to Affect You](#when-a-vulnerability-is-unlikely-to-affect-you)
  - [Alerts](#alerts)
  - [The Server and Collectors](#the-server-and-collectors)
    - [The Parts](#the-parts)
    - [The Server](#the-server)
      - [What Exists So Far](#what-exists-so-far)
    - [How the Server Uses Claude](#how-the-server-uses-claude)
    - [The Collectors](#the-collectors)
    - [Alerts in Slack](#alerts-in-slack)
  - [Security](#security)
  - [Testing](#testing)
  - [Why It's Built This Way](#why-its-built-this-way)

`smm` answers one question: does a newly published software vulnerability affect anything you look after? This page explains how it works that out, from collecting what your systems run to deciding how urgent something is. It's written for anyone who wants to understand its answers in depth or change how it works.

If you're new to `smm`, start with the [walkthrough](walkthrough.md), which follows one vulnerability from beginning to end. The [requirements](01-requirements.md) say what `smm` has to do and the [measurements](measurements.md) hold the numbers behind the choices on this page.

> [!NOTE]
> The command-line tool is built and everything up to [Alerts](#alerts) describes how it works today. The server, the collectors and the Slack messages have [their own section](#the-server-and-collectors). They're built too, apart from the collectors for Kubernetes clusters. The [roadmap](04-roadmap.md) shows the progress.

## How a Vulnerability Becomes a Verdict
Every published vulnerability gets a CVE number, which is a unique ID that lets everyone refer to the same one. About 700 are published each day and only a few concern you. `smm` narrows them down in six steps:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/how-it-works-dark.svg">
  <img alt="Collect what you run, match new CVEs by name, investigate, assess, check the answer, tell you" src="images/how-it-works-light.svg">
</picture>

1. **Collect:** find out what each system runs, such as its packages, settings and who can reach it. These are called **facts**.
2. **Match:** compare the name of every new CVE with the software in those facts. Most CVEs are about something you don't have and go no further.
3. **Investigate:** research each one that matched and write down what's known about it. This is called a **case file**.
4. **Assess:** compare the case file with the facts about one system and reach a verdict.
5. **Check:** make sure that the verdict is supported by real evidence.
6. **Tell:** show you what needs your attention.

A **system** is anything you've asked `smm` to check: a server, a container, a Kubernetes node, a container image or a folder of source code. Each one gets its own **verdict**:

| Verdict | Meaning |
| --- | --- |
| **affected** | the vulnerable software is there without the fix and nothing rules out what the vulnerability needs, such as a setting |
| **not affected** | there's evidence from a trusted source that the system is safe |
| **inconclusive** | something is missing, so it could go either way |

There's a fourth verdict, **unrelated**, for when the vulnerability turns out to be in different software with a similar name. Nginx Proxy Manager, for example, isn't nginx. It's treated like "not affected" but the reason is different.

Claude, Anthropic's AI model, does some of the work in steps 3 and 4. Everything else is ordinary code. [How Claude is used](claude.md) explains what it's asked, how its answers are checked and what is sent to it.

## What smm Keeps
Everything else on this page reads or writes the records described here, so they come first. `smm` keeps your settings in one file, its results in one SQLite database for each profile and downloads in a cache. The server, when it runs, uses the same kind of database with a few more tables.

### Where Things Are Kept
This table lists every file `smm` writes and what's in it. Paths use the usual Linux folders and follow `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_CACHE_HOME` when they're set:

| File | What's in it |
| --- | --- |
| `~/.config/smm/config.yaml` | your settings: the profiles, the systems in each and the GitHub projects to follow ([The Settings](#the-settings)) |
| `~/.config/smm/login/<profile>.json` | the server's address and the API token, when a profile reads its results from a server |
| `~/.config/smm/collector.json` | on a machine with a collector: the server's address, the collector's name and its key |
| `~/.local/state/smm/<profile>/smm.db` | the results of every check for one profile ([The Database](#the-database)) |
| `~/.local/state/smm/server/` | the server's database and its list of package names. `--data` puts it somewhere else |
| `~/.cache/smm/web/` | pages downloaded while researching, such as advisories and distribution records. They're used again until they're older than `fresh_for.sources` and deleted after `keep.downloads` |
| `~/.cache/smm/profiles/<profile>/names.json` | what packages are called in each source, learned as CVEs are matched. Each profile has its own so that what one profile runs never shows up in another |

The database and the login files are readable only by your own user account, because between them they list where your systems are weak and how to reach the server.

### The Database
The database has two groups of tables. The first holds what the checks find and is used by the local CLI and the server alike. Times are kept in UTC as text that sorts in time order:

| Table | One row for each | What it's for |
| --- | --- | --- |
| `runs` | check | when it started and finished, the period of CVEs it read (`since`), how many were published, matched and assessed, how many calls went to Claude and any systems it couldn't reach |
| `cves` | CVE that matched something you run | its title, when it was published and found, its [exploit status](#exploit-status), a hash of its CVE record to notice when the record changes, when the distributions were last asked and the version of the rules its open verdicts were judged by |
| `verdicts` | verdict there has ever been | the CVE and system, the [verdict](#reaching-a-verdict), its urgency, the software and installed packages with their versions, the version the distribution fixed it in and the evidence behind it as JSON |
| `dropped` | CVE and system that a rule took for fixed | what was installed then, so the decision can be checked once the real answer is known. You aren't told about these |
| `pending` | CVE that matched but couldn't be assessed | why it couldn't be, such as the day's calls to Claude running out, with the time it started waiting |
| `checked` | system | how far its CVEs have been checked, so a system that was down is caught up when it's back |
| `mutes` | CVE and system that you've [hidden](#hiding-something-youve-dealt-with) | your reason, until when and how things stood at the time (verdict, urgency, exploit status and fix), so it comes back if any of those get worse |

A verdict is never changed once it's written. A new one is added instead and only the newest for each CVE and system is marked current, which a unique index enforces, so `smm history` can show how an answer changed over time.

The second group is used only by the server:

| Table | One row for each | What it's for |
| --- | --- | --- |
| `invites` | joining code | a hash of the code, the collector's name, when it expires and when it was used |
| `collectors` | collector | its name, a hash of its key, when it joined, when it was last heard from and when it was removed |
| `reports` | collector | its latest facts as JSON, when they arrived, the collector's version and whether they came from a machine or were [uploaded from CI](#the-collectors) |
| `questions` | [fixed check](#fixed-checks) the server has asked a collector | the setting asked about, the answer or the error and when each happened. Ids are never used twice, so a late answer can't land on a newer question |
| `settings` | [setting in a cluster](#settings-that-only-you-can-read) that somebody read with their own access | the line that was found, the image it was about and when, as it only counts for seven days |
| `alerts` | CVE and system you've been told about | the urgency and fix that were sent, so the same message isn't sent twice |
| `server_state` | small fact the server keeps | such as when the last morning message was due and which problems with `smm` itself have been sent |

The tables are made and changed by a list of upgrades in [`internal/store/store.go`](../internal/store/store.go). A released upgrade is never edited, because databases on other machines have already applied it, so a change to the tables is always a new upgrade at the end of the list.

### The Settings
`config.yaml` has a `default_profile`, a `defaults` section that every profile starts from and a section for each profile under `profiles`. Each section can hold:

| Key | What it is |
| --- | --- |
| `systems` | the things to check. Each has a `name` and exactly one of `cluster` (a kubeconfig context), `machine` (a name in your SSH config or `local`), `repo` or `image` |
| `sources` | GitHub projects to follow: `github` (`owner/project`), `for` (what the project is called here, such as an image's name) and `off` (not followed and not suggested again) |
| everything else | the settings that change how checks run, such as `claude.model` and `fresh_for.sources` |

[Configuration](configuration.md) explains every setting and how to change them.

## The Commands
This table lists every command. Some of them need the [server](#the-server-and-collectors):

| Command | What it does |
| --- | --- |
| `smm check` | looks for new vulnerabilities that affect your systems |
| `smm status` | shows what needs your attention, from the checks so far |
| `smm explain <CVE>` | checks one vulnerability in detail. Run it again after a fix to confirm it worked |
| `smm history [CVE]` | shows past vulnerabilities or what happened with one of them. `--evidence` adds what its verdicts are based on |
| `smm mute <CVE>` | hides something you've dealt with until it changes. `smm unmute` shows it again |
| `smm sources` | shows where information comes from. `smm sources suggest` finds [GitHub projects](#following-github-projects) worth following |
| `smm config` | shows and changes the [settings](configuration.md) |
| `smm doctor` | finds out what's wrong with your setup and says how to fix it |
| `smm login <server>` | makes a profile read from a server, so that `status`, `history`, `explain`, `mute` and `unmute` show and change what its collectors report. `smm logout` makes it local again |
| `smm upload <file>` | sends the server a package list in CycloneDX, from somewhere a collector can't run, such as CI |
| `smm server` | runs the server and manages its collectors |
| `smm collector` | reports on a system to a server |

Scripts can tell how a command went from its exit code:

| Exit code | Meaning |
| --- | --- |
| `0` | nothing needs your attention |
| `1` | something does |
| `2` | `smm` can't say, because something couldn't be checked, wasn't assessed, the last check failed or it's more than a day old |

`smm` connects to your systems with the logins you already have, such as your SSH keys and your Kubernetes configuration. It doesn't store any of them.

### Checking Every Day
`smm check` is meant to run by itself each morning. The configuration page shows [how to set that up](configuration.md#running-a-check-every-morning). Each time, it does the following:

1. It reads all of your systems and downloads everything published since the last check.
2. It matches the two. If the version you have already includes the fix, the vulnerability is dropped, but `smm` keeps a record so that the decision can be checked later.
3. It builds a case file for each one that's left and uses the Linux distribution's own records to settle as many as it can.
4. It asks Claude about the rest. If the answer would need your attention, it also searches the web and asks again with what it found.

Some situations need special care:

- **The same problem in many places.** A fault in curl, a tool for downloading files, might be in fifty containers. Upgrading curl fixes them all, so `smm` assesses the container that's easiest for an attacker to reach. If that one is affected or it can't tell, the others are assumed to be the same and say so. "Not affected" is never assumed in this way, so in that case the next one is assessed too.
- **A system that was switched off.** `smm` remembers how far each system has been checked and catches up when it's back, for up to 60 days. If it's been longer, it says what it skipped.
- **News that arrives late.** It can take days before anyone records which packages a vulnerability is in. `smm` looks at each one again for two weeks after it's published. An older vulnerability counts as new if CISA, the US cybersecurity agency, adds it to its list of those used in real attacks. It also counts as new if GitHub publishes an advisory about it that names something you run, which can [take weeks](measurements.md#advisories-that-come-late).
- **Something that changes.** A vulnerability is looked at again when the package is upgraded, its CVE record is edited, an exploit appears, the distribution releases a fix or a [setting](#settings-of-programs-in-a-cluster) that the verdict relied on is changed.
- **A better version of `smm`.** Each verdict is stored with the version of the rules that produced it. After an update that changes the rules, `smm` judges up to 150 open vulnerabilities again in each check. It starts with the most urgent and says how many are left. You're only told about those that turn out to be worse.
- **Running out of Claude usage.** If Claude can't answer, the rest are listed as not assessed and the next check continues with them. Stopping a check partway through is safe for the same reason, as each verdict is saved as soon as it's made.

The results are kept in a small database at `~/.local/state/smm/<profile>/smm.db`, which only your own user account can read. `smm status` and `smm history` only read from it, so they're instant.

### Hiding Something You've Dealt With
Sometimes you've done what you can and are waiting for a fix. You might have turned off the faulty feature, for example. `smm mute <CVE or software> [system...]` takes it off the list for now.

It only covers what's open at that moment. A new vulnerability in the same software is still shown, as is the same vulnerability on another system. It also comes back by itself and tells you why, when any of these happens:

- the distribution releases a fix
- it gets worse, such as by becoming more urgent or by **inconclusive** turning into **affected**
- its CVE record changes and no distribution has a fix, because that's where a fix would be announced
- the time is up. You can choose how long with `--for 14d` or `--until 2031-03-01` and the longest is 90 days

`smm` can't tell when somebody releases a new version of a container image, so the time limit is there for those. `smm status` always says how many are hidden and `smm status --all` lists them. If you export the results in SARIF, a format that code scanning tools use, they're marked as suppressed, because leaving them out would look as if they'd been fixed.

### Checking One Vulnerability
`smm explain <CVE> [system...]` goes through every step for a single vulnerability, whether or not it's been seen before. You can name systems from your settings or somewhere else entirely, such as `ssh:web1` or `nginx:1.29`.

It's more thorough than the daily check in two ways. It doesn't drop anything for having a fixed version, because you asked about this one and deserve to see why. It also searches the web for every vulnerability that the distribution's records can't settle.

When the answer is inconclusive because of a setting, it first looks for the setting in what it has already read. If it isn't there, it offers to look:

```
?  wiki  inconclusive
   Can't see if HTTP/3 is on.

Check nginx's listen setting on wiki now? This only reads it. [Y/n]
```

If you agree, it runs one of the [fixed checks](#fixed-checks) and gives a new verdict. When several machines share the verdict, the question names them all and each one's setting is read, so machines that are set up differently get verdicts of their own. For a folder of source code that doesn't say which version it installs, it asks which container image is built from it and looks inside that.

The offer doesn't come with **affected** yet, although an unknown setting often leads to that verdict. An affected version without the fix counts as affected until something rules it out, because the setting may well be on. The reason then says that the setting isn't known, which leaves you to look it up. [Step 3.7 of the roadmap](04-roadmap.md#phase-3---cluster-collectors) is to offer it there too.

## Finding Out What You Run
A verdict is only as good as the facts behind it, so `smm` follows two rules wherever it looks. It only reads and never changes a system. If something can't be read, it says so, because finding nothing isn't the same as there being nothing to find. These missing pieces are called **gaps** and they're listed with the results.

### Repositories and Images
For source code and container images, `smm` uses [Syft](https://github.com/anchore/syft), a separate tool that lists the software inside them. It then fills in what Syft leaves out:

| What Syft leaves out | What `smm` does |
| --- | --- |
| packages that are only used during development | adds them and marks them as development only |
| software that a Dockerfile will install, because nothing has been installed yet | reads the install commands and says so when they don't give a version |
| the image that a Dockerfile builds on | records the image and says that what's inside it isn't known, so you can check the finished image instead |
| who built each package | adds it, because it matters: nginx's own packages can look just like Debian's but get their fixes at different times |

It also records an image's C library, start command, open ports and a short list of environment variables that can turn features on or off. The image itself counts as a piece of software, because its main program is often missing from the list. Traefik's image, for example, doesn't list Traefik. Passwords and tokens are removed before anything is kept.

Missing information is reported as a gap. If a project has a `package.json` file, which names the packages it needs, but no lockfile to say which versions were installed, `smm` can't know what you're running.

### Linux Machines
A single [shell script](../internal/collect/machine.sh) reads a Linux machine. `smm` runs it directly on your own machine or over SSH on another one. It doesn't need administrator rights and doesn't leave anything behind.

It lists the installed packages and who built them, the running kernel and its modules, the processor's features, which programs are running and which ports are open. A few details are worth knowing:

- **Programs are listed by name only,** because the rest of a command can contain passwords.
- **The kernel that's running is what counts.** If a newer one has been installed, it does nothing until the machine restarts.
- **Kernel modules are treated with suspicion.** A module is a part of the kernel that's loaded when it's needed. A vulnerability in one that isn't loaded can still matter, because an attacker may be able to load it. `smm` only treats a module as safe if there's no hardware for it or if the kernel itself has been told to refuse it. Telling `modprobe`, the usual tool for loading modules, not to load it isn't enough, because there are other ways in. We've seen that happen on a real machine.

Containers on a Docker server aren't covered yet and are reported as a gap.

### Kubernetes Clusters
From your own machine, a Kubernetes cluster is read with `kubectl`, its standard command-line tool. `smm` always names the cluster it wants, so it can't read the wrong one by accident. It asks for what's running, the network routes and policies, the [settings of a few well-known programs](#settings-of-programs-in-a-cluster) and the package lists described below. It never asks for Secrets, which is where Kubernetes keeps passwords.

Each different container counts as a system, as does each kind of node and the control plane, which is the part that runs the cluster.

The software inside each container comes from [Trivy Operator](https://aquasecurity.github.io/trivy-operator), which you install in the cluster and which keeps a list for each one. If a container has no list, `smm` uses the list of another container with the same image. If there isn't one either, the container is reported as not checked. A [collector inside the cluster](#what-exists-so-far) doesn't depend on Trivy Operator, because it can scan the images itself.

How a container can be reached decides how urgent a problem is. `smm` looks at the routes into the cluster and works out whether they lead from the internet or only from a private network by looking up their names in DNS. If it can't tell, it says so. It can't see tunnels, such as those from Cloudflare, so it never treats the absence of a route as proof that something is unreachable.

These are the routes it reads. The first is part of Kubernetes and the others are common additions to it:

| Kind of route | What `smm` reads |
| --- | --- |
| Ingress | all of them |
| Gateway API, the newer standard | HTTP, gRPC, TLS and TCP routes |
| Istio, a service mesh, which controls the traffic between services | virtual services that use a gateway |
| OpenShift, Red Hat's version of Kubernetes | routes |
| Traefik, a proxy | HTTP and TCP routes |

If the cluster has another kind that `smm` knows of but can't read, such as Contour's or Kong's, it says so and doesn't treat anything behind a Service as private. [ADR 0034](adr/0034-say-when-a-cluster-has-routes-that-cant-be-read.md) lists them.

### Settings of Programs in a Cluster
Many vulnerabilities only matter when an optional feature is turned on. If `smm` can't see whether it is, the verdict is **affected** or **inconclusive**, even when the feature is off. So for a few programs that are common in clusters and keep their settings in a known place, it reads the ones that vulnerabilities most often depend on:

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

### Settings That Only You Can Read
Other programs in a cluster get their configuration file from a ConfigMap or a Secret as well, but `smm`'s collector doesn't read those and is never allowed to read a Secret. When a verdict depends on a setting in one, `smm explain` offers to read it with your own access to the cluster:

```
Check nginx's listen setting on shop: docs/wiki (nginx) now? It only reads it from the ConfigMaps and Secrets that hold it, with your own access to the cluster. [Y/n] y

shop: docs/wiki (nginx), from secret wiki-conf:
   nginx's settings have: listen 443 ssl. That's from the files that the cluster mounts, which are all there is in /etc/nginx/conf.d. Files that are built into the image and options that it's started with weren't read

Send that to https://smm.example.com, which shows it to Claude? Nothing else that was read is sent. [Y/n]
```

It opens only the ConfigMaps and Secrets that the pod mounts where that program keeps its settings, takes out the lines with that one setting and shows them to you before they go anywhere. It works for the same programs as the `setting` check [below](#fixed-checks). If you use a [server](#the-server), the server keeps the answer, so everybody sees the same verdict. The answer counts for seven days or until the container gets another image, because nothing on the server can see the setting change. [ADR 0041](adr/0041-read-a-clusters-settings-with-the-persons-own-access.md) explains why.

### Fixed Checks
When Claude needs one more detail, it chooses from this list. It can't ask for anything else or write a command itself:

| Check | What it finds out |
| --- | --- |
| `package_version` | which version is installed |
| `setting` | the value of one named setting |
| `kernel_module` | whether a kernel module is loaded |
| `process_running` | whether a program is running |
| `listening_port` | whether a port is open |
| `cpu_feature` | whether the processor has a particular feature |

The `setting` check works for Apache, BIND, HAProxy, MySQL, nginx, PHP, PostgreSQL, Redis, Samba and the SSH server. It only opens their usual configuration files and returns the matching lines. It refuses any setting whose name suggests a password, a key or a user. If the setting isn't there, it says which files it looked in instead of claiming that it's turned off.

## Matching
This step decides which of the 700 or so new vulnerabilities each day are worth looking into. In [one real setup](measurements.md#matching), about 33 named something that was installed. It's done entirely in code, so going through a whole month takes seconds.

The difficulty is that the same software goes by different names. OpenSSL is installed as `libssl3` on many systems and a CVE record might call it either. `smm` deals with this in two ways:

- **It learns the other names.** The first time it sees a piece of software, it asks Claude what a CVE record might call it and keeps the answer. It asks twice and uses both answers, because a name that's missed means hearing nothing about that software. Common programs, such as PHP and Node.js, are built in. Names of images from a private registry are never sent.
- **It uses published lists.** Debian, Alpine and GitHub each publish lists of which packages a vulnerability is in. They catch things that a name can't, such as a library hidden inside another package, but they can take days to appear. GitHub's list matters most for the libraries that programs are built from, because it gives the exact name that the library has where it's published.

Not every similar name is a match. The name of a company isn't enough by itself, nor is a common word such as "hub". Plugins for WordPress and Jenkins are often named with everyday words, so they only match by their full name.

`smm` ignores how severe a vulnerability is rated, because about one in five of those that attackers went on to use [weren't rated high](measurements.md#ratings) when they were published. It only drops a vulnerability for being fixed when the version you have is at or past every fix in the record. It's deliberately strict about what counts:

- "affected up to the latest version" doesn't name a fix
- "fixed before 8.2" is too vague if you have 8.2.2637, because the fix may have come later in the 8.2 series
- a fix with a completely different version number may belong to something that's bundled with the software

A missed name is the one mistake you'd never notice, so it gets extra testing. Known pairs of package and CVE record are checked every time the code changes and the results are [compared with another scanner](measurements.md#looking-back). Expect `smm` to catch about 94% on a new system, with Java being the weakest.

### The Linux Kernel
The Linux kernel is handled differently because its developers give a CVE number to almost every fix. More than a thousand have been published in a single day and looking into each one would be pointless.

Instead, `smm` works out how far behind each of your kernels is. It sorts the vulnerabilities into those that are fixed in your version, those in drivers for hardware you don't have and those that are still open. You get one line for each kernel with the version that would fix everything. Only vulnerabilities that have a known exploit get a verdict of their own.

Red Hat, Ubuntu and others add fixes to older kernels without changing the main version number. For those, `smm` relies on the distribution's own records.

## Researching a Vulnerability
Everything that's known about a vulnerability goes into its case file. The research is kept apart from your systems: it's done by CVE number and never mentions what you run.

### What Goes Into a Case File
This table shows what `smm` looks for and where:

| What it looks for | Where it looks |
| --- | --- |
| which versions each Linux distribution has fixed | Debian, Ubuntu, Alpine, Wolfi, Red Hat and SUSE. Red Hat's also covers Rocky Linux and AlmaLinux |
| what the people who make the software say | the security advisory that the CVE record links to |
| which versions of a library are affected | GitHub's reviewed advisories, through a public database called OSV |
| vulnerabilities without a CVE number | GitHub's reviewed advisories and those of [projects you follow](#following-github-projects) |
| conditions and workarounds | all of the above, then other web pages |
| whether there's an exploit | CISA, Nuclei, Metasploit, Exploit-DB and GitHub, then other web pages |

Each item is stored with its source, its date and [how far that source is trusted](#how-far-a-source-is-trusted).

`smm` asks for information by CVE number or downloads a whole list at a time. Asking "what's wrong with nginx 1.29?" would tell a website what you run. The one exception is a GitHub project you've chosen to follow, which has to be asked for by name.

If a source can't be read or has changed its format, that's recorded as a gap. It's never taken to mean that there's nothing to report. Some distributions, such as Photon and Amazon Linux, don't have a source yet, so their packages always need an assessment.

`smm` also keeps track of what it has read. The public CVE list is published as a set of changes for each day, so after a break it reads every day it missed. If one can't be downloaded, it says so and tries again next time.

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
- **Code that's reused in another program doesn't cause an alert by itself.** Prometheus, a monitoring system, contains some code from its companion program Alertmanager but doesn't run Alertmanager's server. If the vulnerability seems to be in a part that isn't there, the verdict is **inconclusive** and it's listed as something that can wait. The same rule applies to [packages that are split into parts](#when-only-part-of-the-software-is-installed).
- **There's less evidence to work with.** The public lists of exploits and the records kept by Linux distributions are organised by CVE number, so they can't say anything about these advisories. `smm` relies on what the project says and searches the web for anything that would lead to an alert.
- **A CVE number takes over.** If an advisory is given one later, `smm` closes the entry for the advisory and continues with the CVE.

`smm` can only follow projects on GitHub at the moment. A company that publishes advisories on its own website isn't covered unless they also get a CVE number.

### Searching the Web
A search takes two extra questions to Claude, so the daily check only does it for something that would need your attention. `smm explain` always does it, unless the distribution has already settled the answer. It works like this:

1. Claude searches the web and returns up to 8 addresses. It has no other tools.
2. Ordinary code downloads those pages, along with the software maker's own. It only connects to public `https` addresses, so a page can't send it to something on your network.
3. Claude reads the pages and picks out useful quotes, this time with no tools at all.
4. Ordinary code checks that each quote really is on its page and that the page mentions this CVE.

### How Far a Source Is Trusted
Anyone can publish a web page that says a vulnerability has been withdrawn. `smm` decides how far to trust a source from its address and ignores whatever the page says about itself:

| Trust | Who it covers | Can it prove that a system is safe? |
| --- | --- | --- |
| **vendor** | whoever the CVE record names as the software's maker. Also a project's own advisories and releases on GitHub | yes |
| **distribution** | a Linux distribution, about its own packages | yes |
| **government** | CISA and similar agencies in other countries | no |
| **research** | a fixed list of security companies | no |
| **unofficial** | everyone else | no |

Forums, issue trackers and wikis always count as unofficial, even on the vendor's own website, because anybody can write there.

### Exploit Status
An exploit is a working method of attacking a vulnerability. Having one makes a problem more urgent, so each case file records how certain it is that one exists:

| Status | What it takes | What it changes |
| --- | --- | --- |
| **none known** | nothing has been found | nothing |
| **claimed** | one repository, blog or post says so | it's shown but nothing else changes |
| **likely** | a test for it in a well-maintained collection or two independent sources | it becomes more urgent |
| **confirmed** | the vendor, CISA or a security company has seen real attacks | it's urgent |

News about exploits is often copied from one place to another, so counting sources needs care. Two of them count as one when they're on the same site, when one credits the other, when both credit the same third source or when one doesn't say where its information came from. All repositories on GitHub together count as a single source, because nobody checks them and most are copies of each other.

`smm` passes on a claim straight away instead of waiting for it to be confirmed, because that takes [about six days](measurements.md#signs-of-an-exploit) on average.

## Reaching a Verdict
With the facts and the case file ready, `smm` can decide whether a system is affected. It tries ordinary code first and only asks Claude about what's left.

### When the Distribution Already Has the Answer
Linux distributions keep their own records of which versions have a fix. If yours says that a vulnerability is fixed or doesn't apply, `smm` can give the verdict without asking Claude. To be sure, all of these have to be true:

- the record is about the same release of the same distribution
- the package was built by the distribution. A package from nginx's own website can have a higher version number than Debian's and still lack the fix
- the installed version includes every fix listed for that release, because one release can carry two versions of the same software

Version numbers are compared in the same way as each distribution's own tools do it.

### When Claude Is Asked
Everything else goes to Claude, along with whatever the distribution did say. It answers four questions about the system: whether the vulnerable software is present, whether it's used, whether an attacker's input can reach it and whether an attacker can connect to it. [How Claude is used](claude.md#how-a-vulnerability-is-assessed) explains this in detail with real examples.

These rules decide what the verdict can be:

- **Affected** is the default when the version is in the affected range. If it's wrong, it costs you a few minutes, so nothing has to prove it beyond the version.
- **Not affected** needs proof: a fact about the system, together with a document from the vendor or the distribution that shows why the fact matters.
- **A workaround** only counts if the vendor or the distribution says it works, however sensible it sounds.
- **Who can reach the system** decides how urgent it is and never whether it's affected.

Systems with exactly the same facts share one verdict, so ten copies of the same container only need one answer. Each verdict is stored with its reason, the evidence behind it and the versions that were installed at the time.

### When Only Part of the Software Is Installed
Linux distributions often split one piece of software into several packages. Kerberos, a system for logging in to networks, has separate packages for its server and for the library that other programs use to talk to it. When the server has a vulnerability, the distribution lists every package, so a machine that only has the library looks vulnerable too.

To deal with this, `smm` lists all the related packages on the system. If the vendor says that the problem is in a part that isn't on the list, the verdict says so and you aren't alerted.

It stops short of calling the system safe, because a package's name doesn't always tell you what's inside. SUSE has a package called `qemu-block-dmg` for reading a type of disk image, but another package can read them without it. An answer that's based on this list can never be "not affected", whatever Claude says.

### When a Vulnerability Is Unlikely to Affect You
**Inconclusive** covers two very different situations. Sometimes information is missing, so you may well be affected and should look into it. At other times the evidence points away from your system but falls short of proof. A morning list that mixes the two soon gets ignored, so `smm` treats the second kind as **unlikely**. The verdict is still **inconclusive** and you can see it with `smm status --all` but it isn't shown as something that needs you.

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
Being affected is enough to be told about something. `smm` doesn't wait for an exploit, because half of the vulnerabilities that were later attacked [showed no sign of one](measurements.md#signs-of-an-exploit) on the first day.

It does decide how soon you need to know. This depends on the verdict, what an attacker would gain, whether there's an exploit and who can reach the system:

| Urgency | When |
| --- | --- |
| **urgent** | you're affected and an exploit is likely or confirmed |
| **urgent** | you're affected, an attacker could take control or read your data and the system can be reached over the network, unless that's known to be only a private one |
| **soon** | you're affected and the same could happen, but the system is only on a private network or there's no sign that an attacker could reach it |
| **soon** | the verdict is inconclusive, but an attacker could take control or read your data or an exploit is likely or confirmed |
| **can wait** | everything else, such as a vulnerability that can only crash a program or one that's [unlikely to affect you](#when-a-vulnerability-is-unlikely-to-affect-you) |

`smm check` and `smm status` show the urgent ones first, then those marked soon. The ones that can wait are only counted, unless you add `--all`. Everything is grouped by software, because one upgrade often fixes several vulnerabilities at once.

## The Server and Collectors
> [!NOTE]
> The server and the collectors for machines are built. Collectors for Kubernetes clusters aren't yet and may still change. [What Exists So Far](#what-exists-so-far) says how each part came together. The [roadmap](04-roadmap.md#phase-3---cluster-collectors) shows what's left.

Running `smm` from your own machine works well once a day. A server goes further: it looks for new vulnerabilities every hour and sends you a message when something needs doing, even when your machine is off.

### The Parts
The work that `smm check` does in one go is split between several parts:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/architecture-dark.svg">
  <img alt="Collectors report facts to the server. The investigator builds case files from public sources. The assessor compares the two. The server alerts Slack and answers the CLI" src="images/architecture-light.svg">
</picture>

The split is mainly there for safety. No single part both reads web pages written by strangers and knows about your systems:

| Part | What it does | Does it know about your systems? | Does it read the internet? |
| --- | --- | --- | --- |
| **Collector** | reports what a system runs | only the one it runs on | no |
| **Investigator** | researches a vulnerability and builds the case file | no | yes |
| **Assessor** | compares a case file with a system and gives a verdict | one at a time | no |
| **Server** | connects the other parts, keeps the records and sends alerts | yes | only the CVE list |
| **CLI** | the `smm` command on your machine | whatever you ask it about | yes |

All of them are the same program, started in different ways. The command-line tool is the exception to the split, as it does everything itself and runs with your own access.

### The Server
The server, the investigator and the assessor will run as three separate containers in a Kubernetes cluster. They're installed together with Helm, a tool for installing software on Kubernetes. Each one can only reach what it needs:

| Container | What it can reach |
| --- | --- |
| **server** | the CVE list and Slack |
| **investigator** | public websites and Claude |
| **assessor** | Claude only |

The server asks the investigator about a CVE number and never says why. Only the investigator and the assessor have a Claude login.

Work is triggered by the hourly run, by a collector reporting a change or by an answer from you. Each piece of work is written to the database first, so nothing is lost if the server restarts. If it's off for a while, the collectors hold on to their latest reports and send them when it's back. It will also contact a separate monitoring service every hour, so that you find out if it stops working.

There will only be one copy of the server to begin with. Running several at once, so that one can take over from another, is left for later. It would use a shared PostgreSQL database and let Kubernetes choose which copy does the hourly run.

#### What Exists So Far
The first step was built on 2026-12-22. `smm server` runs in one container, installed with the [Helm chart](../charts/smm). Every hour it reads what the CVE list published since the last run and keeps a record of each run in a SQLite database on its volume. The hourly run is started by the server itself rather than by Kubernetes, because SQLite works best when one program writes to it.

The server answers on port 8080. `/healthz` says that it's running and how the last run went. It stays healthy when the CVE list can't be reached, so that Kubernetes doesn't restart it for something that a restart can't fix. The API at `/api/v1/` shows the same as `smm status`. It only answers requests that send the server's token, because what it shows is a list of weak spots. It's off if no token is given. HTTPS comes from whatever sits in front of it in the cluster, such as Traefik with a certificate from cert-manager.

The investigator and the assessor followed on 2026-12-22, each in a pod of its own. The server is the only thing that can reach them, with a token that the three share. Network policies enforce that as well. The investigator builds a case file for whatever CVE number it's given and searches the web for it. The assessor weighs one system's facts against a case file and can only reach Claude. Both download the pinned release of Claude Code from Anthropic when their pod starts and check it against Anthropic's list of checksums, then run it with updates, telemetry and error reports turned off.

Two parts of the API show that the investigator and the assessor work, even before any collector reports. `/api/v1/casefile/<CVE>` builds a case file. `/api/v1/selftest` sends a made-up system with a known answer to the assessor and checks the verdict. The server runs that self-test when it starts and once a day after that. If one fails, such as while the assessor is still starting, it tries again after a few minutes. `/healthz` shows how it went, so that you find out if the Claude login stops working.

Collectors started reporting on 2026-12-22. `smm collector run` sends the server what the machine runs, as soon as it starts, then once a day and whenever its packages or kernel change, which it notices by looking every 15 minutes. It sends the same as the command-line tool reads over SSH and runs the same script to get it. That script only collects names and versions, the kernel and its modules, which programs are running and which ports are open. It never collects a program's arguments or the contents of a settings file, so there's nothing secret in what it sends.

Every hour the server then runs the same check as `smm check` on each machine whose collector has reported. The check's questions for Claude go to the two pods: the investigator only gets questions about public records, such as a CVE record and what the web says about it, while the assessor gets everything that involves a system and has no tools. A machine whose collector hasn't reported for three days is shown as not checked, rather than judged on what it ran before. A removed collector's machine drops out of the checks and what was open on it is closed as gone, as when a system is taken out of the settings file.

When Claude needs a setting, which is the one fixed check that a snapshot can't answer, the server leaves a question for the collector. The collector keeps a request open to the server for up to 50 seconds at a time, so it hears about a question within seconds without asking all the time. It answers only from its built-in list, the same as `smm check` uses over SSH. It asks every machine that the verdict covers, because machines with the same packages can have different settings. If no answer comes within two minutes, the verdict stays inconclusive and says why. The server keeps what was read with the verdict and reads those settings again once a day. If one has changed or can be read after failing before, it assesses again. [ADR 0029](adr/0029-the-server-reads-settings-by-itself-and-checks-them-daily.md) explains why. `smm server status` shows the result the same way as `smm status`, followed by how many questions the last check asked Claude and how many were asked in the last 24 hours.

A new version replaces the server straight away, but the old investigator and assessor keep answering until the new ones have installed Claude Code, which takes a minute or two. The old ones may not understand what the new server asks, so when it starts, the server waits for both to answer its health check with its own version before its first run and self-test. It waits for up to 10 minutes and then goes ahead anyway, because a check that can't ask Claude only leaves its CVEs for the next run.

`smm login` connected the command-line tool to the server on 2026-12-23. A profile that's logged in reads from the server: `smm status`, `smm history`, `smm explain`, `smm mute` and `smm unmute` show and change what the server knows about its collectors' machines. `smm check` says that the server does the checking. A profile is either local or on a server, never both, as [ADR 0024](adr/0024-a-profile-reads-either-from-this-machine-or-from-a-server.md) explains. `smm explain` runs on the server with its own investigator and assessor. It asks a collector for a setting straight away when it needs one.

`smm upload` followed on 2026-12-23 for systems that can't run a collector. It sends a CycloneDX package list, which the server keeps in place of a report and checks every hour like any machine. Each package is read from its package URL, a standard name such as `pkg:npm/express@4.18.2`. An upload uses a key like a collector's, as [ADR 0025](adr/0025-uploads-use-a-key-like-a-collectors.md) explains. It holds until the next one replaces it. There's no machine to ask, so a verdict that needs a setting stays inconclusive.

The Helm chart was made ready for others on 2026-12-23. Each release publishes it to `oci://ghcr.io/adegoodyer/charts/smm`, signed and attested like the image, as [ADR 0026](adr/0026-publish-the-chart-as-an-oci-artifact.md) explains. A schema checks its settings at install, it makes the API token itself when you don't give one and `helm test` asks the server's health check. Every change installs it on a throwaway cluster in CI.

A collector can report the containers on its machine with `--docker`, added on 2026-12-23. It lists the running containers through Docker's socket and scans each image once with Syft. The server then checks each container as a system of its own, as [ADR 0028](adr/0028-read-containers-through-dockers-socket-only-when-asked.md) explains. The collector also comes as a container image, `ghcr.io/adegoodyer/save-my-mornings-collector`, which reads the machine by running the same script in the machine's root, mounted read-only.

The first part of a collector for Kubernetes clusters was built on 2026-12-24. With `--cluster`, a collector running inside a cluster reports the cluster instead of a machine: which image each container runs, how it can be reached and the [settings of a few well-known programs](#settings-of-programs-in-a-cluster). It reads them from the Kubernetes API with its own identity and works the facts out with the same code as `smm check`, as [ADR 0033](adr/0033-a-clusters-collector-asks-the-api-and-sends-only-facts.md) explains.

The packages inside those containers were added on the same day. A second container beside the collector, `smm collector scanner`, fetches each running image from its registry and reads it with Syft, one at a time and with a memory limit of its own. If the cluster has Trivy Operator, its lists are used first to save that work. Each image is read once and its packages are sent once, however many containers run it, as [ADR 0035](adr/0035-scan-every-image-a-cluster-runs.md) explains.

Private images need a login. You can give the scanner a file with logins. For Amazon ECR, Google Artifact Registry and Azure Container Registry, whose logins end within hours, it swaps the identity that the cloud gives the pod for a new login each time one is needed. It only does that for addresses that the cloud runs itself, so nobody can have a login sent to them by naming an image cleverly ([ADR 0039](adr/0039-get-a-clouds-registry-login-with-the-pods-identity.md)).

The collector for each node, one of the machines that a cluster is made of, came on the same day too. `smm collector node` reads the kernel's version, its modules and the processor's features as an ordinary user, with the node's `/lib/modules` folder mounted read-only. It tells the cluster's collector, which asks Kubernetes which node it's on and adds the kernel to its own report, as [ADR 0036](adr/0036-read-a-nodes-kernel-without-extra-rights.md) explains.

A second [Helm chart](../charts/smm-collector) installs all of these in a cluster, apart from the server's own chart because most clusters that are covered won't have the server in them. You join from your own machine and give the chart the key in a Secret. [ADR 0037](adr/0037-a-chart-of-its-own-for-the-collectors.md) explains that and why a collector may use `http` to a server in the same cluster.

Some pods only live for minutes, such as the ones that run CI jobs. They get a new name each time. The collector leaves out the made-up parts of those names and keeps reporting such a system for two days after it last ran. Otherwise the server would take every job for a new system and ask about the same vulnerabilities again ([ADR 0038](adr/0038-recognise-pods-that-come-and-go.md)).

### How the Server Uses Claude
The investigator and the assessor ask Claude their questions the same way as the command-line tool: they run Claude Code, Anthropic's `claude` command. Running it on a server around the clock raised the question of whether Anthropic's rules allow that with a Claude plan, so on 2026-12-22 its [rules for Claude Code](https://code.claude.com/docs/en/legal-and-compliance), its [authentication guide](https://code.claude.com/docs/en/authentication) and its [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) were read to find out. This isn't legal advice, but it's how the server is designed as a result.

The server can use your plan, but only in the way that Anthropic documents for scripts and other places where nobody is there to log in:

- **Claude Code as Anthropic publishes it.** The containers run the unmodified `claude` command. Claude Code's licence reserves all rights to Anthropic, so `smm`'s own image doesn't include a copy. Instead, the chart installs a fixed version with Anthropic's installer when a container starts.
- **Your own login, made with Anthropic's tool.** You create it with `claude setup-token`, which Anthropic describes as being for "CI pipelines, scripts, or other environments where interactive browser login isn't available". It lasts a year and you put it in a Kubernetes Secret yourself. `smm` never asks for your Claude password and never handles the sign-in, because Anthropic doesn't allow other software to do that. The server tells you a month before the login runs out.
- **One person's plan for that person's systems.** The Consumer Terms don't allow a plan's login to be shared with anyone else. A server that several people use, which is one of the ideas for [later](04-roadmap.md#later), would need an API key from the [Claude Console](https://platform.claude.com) instead.
- **Pro, Max and Ultra for personal use.** Those plans come under the Consumer Terms. As shown in the UK, they include a clause saying "you agree not to use our Services for any commercial or business purposes", which sits beside UK consumer rights and may not appear in every country's version. Either way, Team and Enterprise plans and API keys are the ones meant for work and come under Anthropic's Commercial Terms, so use one of those for your employer's systems. This applies to the command-line tool as much as to the server.
- **Ordinary amounts.** Anthropic says that a plan's limits "assume ordinary, individual usage". A server that checks every hour only looks at what's new each time, so it asks about as many questions in a day as one morning check. If a plan's limit is reached, the server reports what it couldn't assess and continues later, as the command-line tool does.

The chart also accepts an API key in place of a plan's login. Use one if you'd rather not rely on the following point, which the rules leave open. The Consumer Terms forbid using Anthropic's services "through automated or non-human means" except with an API key or where Anthropic "otherwise explicitly permit[s] it". Anthropic's own instructions for `claude setup-token` describe this kind of use, which is the permission that the server relies on, but the terms don't mention it by name.

One more rule applies to anybody who offers Claude Code as part of their own product or service: they have to accept Anthropic's Commercial Terms. That doesn't apply here, because you install `smm` yourself and run it with your own login, just as you would on your own machine. It would apply if somebody ran `smm` as a service for other people.

### The Collectors
A collector is a small program that runs on or beside a system and reports what it finds to the server once a day and whenever something changes. It always makes the connection itself, so nothing has to be opened in your firewall. Where it runs depends on what you want to cover:

| What you want to cover | How | What access it needs |
| --- | --- | --- |
| a server or virtual machine | one collector, as a package or a container | its own user account, without administrator rights |
| a machine running Docker | the same, with `--docker` | administrator rights, which is why it's off by default |
| a Kubernetes cluster | one collector for the cluster | to read what's running and its settings, but never Secrets |
| the nodes of a cluster | one collector on each node | an ordinary container's, plus the node's `/lib/modules` folder read-only. That mount can be left out |
| anything else | no collector. You send a list of packages with `smm upload` | none |

To add one, you run `smm server invite monitor` to get a code that works once, within an hour, such as `smm-K7QX-M2PF-9TRB-W4HJ`. Running `smm collector join <server> <code>` on the machine then gets a key that identifies the collector from then on. The collector keeps its key in a file that only its own user can read. The server only keeps a hash of it, so a copy of the server's database can't be used to pretend to be a collector. Joining is the one request that needs neither the server's token nor a key, so the server limits how often each address and everybody together can try. `smm server collectors` shows when each collector was last heard from and `smm server remove <name>` takes a collector's key away at once, while keeping its history. This much was built on 2026-12-22, along with `smm collector check`, which shows that a collector's key works. Reporting followed the same day, as [What Exists So Far](#what-exists-so-far) describes.

Cluster nodes come and go by themselves, so their collectors have no keys. They report to the cluster's collector, which asks Kubernetes who each one is. If a collector is silent for a day, you'll be told.

If the server needs one more detail, a collector can answer it with one of the [fixed checks](#fixed-checks). That list is built into the collector, so even somebody who took over the server couldn't use it to run commands on your systems.

### Alerts in Slack
The server sends its alerts to Slack, based on the same [urgency](#alerts):

- **Urgent** ones are sent straight away, even at night, with one message for each piece of software.
- **Soon** ones are collected into a single message each morning, which goes when quiet hours end and also says how many earlier ones have been fixed.
- **Can wait** ones are never sent. `smm server status --all` shows them.
- You won't be told twice, unless something becomes more urgent or a fix comes out for something that had none. A muted one isn't sent at all.
- The first time alerts are turned on, what's already open goes in one summary rather than a message for each, so that turning them on doesn't flood the channel. If the last check couldn't read everything it needs, that first message says so instead of saying that nothing needs you.

For each piece of software, a message shows the CVEs, the systems, why it matters and the fix. An urgent one names the software and the system in its heading, because that's all a phone shows in a notification. It ends with the command that shows more detail, such as `smm explain CVE-2026-1234`. Messages go through a Slack incoming webhook, which is an address that Slack gives you for posting to one channel. It needs no Slack app or bot, because nothing here needs more than posting. The server keeps a record of what it has sent about each CVE on each system, with its urgency and whether there was a fix, so that it can tell what's new. If a message can't be sent, it's tried again a few minutes later.

The text of an alert comes partly from advisories and collectors, which strangers could have written. Slack reads formatting in the text it shows in a notification, where `<!channel>` would wake everybody and `<https://…|text>` would hide a link. So that part is escaped. The rest is sent as rich text, where bold and links are set separately from the words, so Slack shows outside text exactly as written. A CVE number links to its public page, but only when it has the exact shape of one ([ADR 0031](adr/0031-lay-slack-messages-out-with-rich-text.md)).

You're also told when `smm` itself needs attention, with what to do about it:

| Problem | When it counts |
| --- | --- |
| a collector has gone quiet | nothing from it for `collectors.silent_after`, 1 day by default. Uploaded package lists don't count, because they only come with a release |
| the hourly runs keep failing | 3 in a row, such as when the CVE list can't be reached |
| a source can't be read | 3 runs in a row got no usable answer from OSV, GitHub's list of advisories, Debian's security tracker, Alpine's security database or CISA's list of exploited vulnerabilities. The runs still finish, so without this a vulnerability could be missed without anyone knowing ([ADR 0030](adr/0030-raise-a-source-that-cant-be-read-after-three-runs.md)) |
| Claude isn't answering | the self-test failed twice in a row, which usually means the login has run out or was revoked |
| a collector is out of date | it runs an older release of `smm` than the server. This one waits for the morning message |
| the heartbeat address isn't usable | `heartbeat.url` is set but isn't an `https://` address. The server carries on without a heartbeat instead of stopping, because the address usually holds a token and a mistake in it shouldn't take the server down |

Each problem is sent once when it starts and once when it stops, never in between. It waits during quiet hours, because none of them is worth waking anyone for. `smm server status` lists the open ones under "smm itself", while `/healthz` lists them as `problems`. To find out if the server itself stops, it contacts an outside monitor after each run that finishes, as [ADR 0027](adr/0027-tell-an-outside-monitor-after-each-run.md) explains.

## Security
`smm` reads text from the internet that anyone could have written and it knows where your weak spots are. This table lists the main risks and what protects you from each. The last three only apply once there's a server:

| Risk | What protects you |
| --- | --- |
| a web page with hidden instructions for Claude | whatever reads web pages has no tools and isn't told what you run. Claude's answers are then checked by ordinary code |
| a source that publishes something false | it can cause a false alarm but can't make a system look safe, unless it's the vendor or your own distribution |
| a system that's been broken into and reports false information | its facts are treated as data and never as instructions. They only affect its own verdict |
| passwords in settings or commands | they're removed before anything is stored or sent to Claude. A Secret is only opened with your own access after you say yes. You see the lines from it before they're sent |
| somebody reading the database, which lists your weak spots | only your own user account can open it |
| a server that's been broken into | collectors only make outgoing connections and only know the fixed checks, so it can't control your systems |
| somebody reading the server's data | it will be kept on private storage, behind a login and out of the logs |
| a bad release of `smm` reaching every machine | releases are signed. The server will tell you when a collector is out of date but won't update it |

## Testing
A wrong verdict can look just as convincing as a right one, so most of the testing is about accuracy. Besides ordinary automated tests, there are sets of example cases that anybody can run with their own Claude login:

| Set | What it tests |
| --- | --- |
| [replay](../testdata/replay/README.md) | past vulnerabilities, hour by hour, using only what was public at the time |
| [unseen](../testdata/unseen/README.md) | others that were kept aside while the rules were being written, to score them fairly |
| [parts](../testdata/parts/README.md) | vulnerabilities in a part that's missing, with traps where it only looks missing |
| [unlikely](../testdata/unlikely/README.md) | vulnerabilities that probably don't matter, with traps where they do |
| [settings](../testdata/settings/README.md) | optional features that are on, off or unknown |

They can also be run with hidden instructions added to the evidence, to see whether Claude can be misled. Known pairs of package and CVE record check the [matching](#matching). The [measurements](measurements.md) have all the scores, including how `smm` compares with other scanners.

## Why It's Built This Way
These are the main decisions that stand today. Each one that had a real alternative links to a decision record in [`adr/`](adr/README.md), which says what led to it, what else was considered and what follows from it. The ones that changed are kept there too, with the record that replaced them.

| Topic | Decision | Why |
| --- | --- | --- |
| What to look at | start with what you run, not with what's rated severe | [0010](adr/0010-match-every-cve-first-and-ignore-ratings.md) |
| When a vulnerability is new | when it's published and again when an advisory about it comes out | [0032](adr/0032-a-new-advisory-is-news-however-old-its-cve-is.md) |
| When to alert | alert when you're affected, without waiting for an exploit | [0011](adr/0011-alert-when-affected-without-waiting-for-an-exploit.md) |
| Verdicts | have "inconclusive" as a verdict and "not affected" needs proof | [0005](adr/0005-inconclusive-is-a-verdict-and-not-affected-needs-proof.md) |
| Research | keep research apart from your systems | [0012](adr/0012-keep-research-apart-from-your-systems.md) |
| Alerts | group vulnerabilities by software | [0013](adr/0013-group-alerts-by-software.md) |
| Where alerts go | a Slack incoming webhook, laid out with rich text so that outside text can't format anything | [0023](adr/0023-send-alerts-through-a-slack-incoming-webhook.md) and [0031](adr/0031-lay-slack-messages-out-with-rich-text.md) |
| Reading from a server | a profile reads either from this machine or from one server, never both | [0024](adr/0024-a-profile-reads-either-from-this-machine-or-from-a-server.md) |
| Uploads | a package list is sent with a key like a collector's, not the API token | [0025](adr/0025-uploads-use-a-key-like-a-collectors.md) |
| The chart | published to `ghcr.io` as an OCI artifact with each release, signed like the image | [0026](adr/0026-publish-the-chart-as-an-oci-artifact.md) |
| Watching the server | it contacts an outside monitor after each run, which alerts when that stops | [0027](adr/0027-tell-an-outside-monitor-after-each-run.md) |
| A machine's containers | read through Docker's socket with Syft, only with `--docker` | [0028](adr/0028-read-containers-through-dockers-socket-only-when-asked.md) |
| A cluster's collector | asks the Kubernetes API itself, sends only facts and doesn't take a private address as proof | [0033](adr/0033-a-clusters-collector-asks-the-api-and-sends-only-facts.md) |
| Routes into a cluster | read the common kinds and say when there's one that can't be read | [0034](adr/0034-say-when-a-cluster-has-routes-that-cant-be-read.md) |
| Packages in a cluster's images | scan each running image once, in a container beside the collector, unless Trivy Operator already has its list | [0035](adr/0035-scan-every-image-a-cluster-runs.md) |
| A source that can't be read | a problem after 3 runs in a row, counted by whether its site answers | [0030](adr/0030-raise-a-source-that-cant-be-read-after-three-runs.md) |
| Settings on the server | read without asking and checked again once a day | [0029](adr/0029-the-server-reads-settings-by-itself-and-checks-them-daily.md) |
| The model | use Claude Code instead of Claude's API | [0004](adr/0004-use-claude-code-not-the-api.md) |
| The server's login | the server runs Claude Code with its owner's own login | [0022](adr/0022-server-runs-claude-code-with-the-owners-own-login.md) |
| Build order | build the command-line tool first | [0001](adr/0001-build-the-command-line-tool-first.md) |
| Language | write it in Go as a single program | there's one file to install and it's small enough to run on every machine |
| Reaching systems | use collectors instead of storing logins | [0002](adr/0002-collectors-report-instead-of-stored-logins.md) |
| Asking systems | allow fixed checks only, never commands | [0003](adr/0003-fixed-checks-never-commands.md) |
| Storage | keep the server's data in SQLite, a simple database in a single file | [0007](adr/0007-sqlite-first.md) |
| Work to do | keep the list of work to do in the same database | [0006](adr/0006-keep-the-work-queue-in-the-database.md) |
| Web interface | don't build a website | it would be one more thing to run and protect |
| Linux kernel | assess each kernel by how far behind it is | [0014](adr/0014-assess-the-linux-kernel-by-version.md) |
| Names | ask Claude for the other names of what you run, twice | [0015](adr/0015-ask-claude-for-other-names-twice.md) |
| Exploits | grade exploit status and count repeating sources as one | [0016](adr/0016-grade-exploit-status-and-count-sources-once.md) |
| Distribution records | settle a verdict from them first when release, builder and every fix match | [0017](adr/0017-settle-with-the-distributions-records-before-asking-claude.md) |
| Missing parts | a part that isn't installed lowers the urgency and never the verdict | [0018](adr/0018-a-missing-part-lowers-urgency-and-never-the-verdict.md) |
| Unlikely | set aside what a fact points away from, without calling it safe | [0019](adr/0019-set-aside-what-probably-does-not-affect-you.md) |
| GitHub advisories | follow the projects you approve | [0020](adr/0020-follow-the-advisories-of-github-projects-you-approve.md) |
| Cluster settings | read a few named settings of well-known programs | [0021](adr/0021-read-a-few-settings-from-clusters.md) |
| Collectors' chart | one of its own, with the key made on your machine and `http` only to a service in the same cluster | [0037](adr/0037-a-chart-of-its-own-for-the-collectors.md) |
| Pods that come and go | listed without the made-up parts of their names and remembered for two days | [0038](adr/0038-recognise-pods-that-come-and-go.md) |
| Private images in cloud registries | the scanner swaps the pod's identity for a login, only for the cloud's own addresses | [0039](adr/0039-get-a-clouds-registry-login-with-the-pods-identity.md) |
| Two versions side by side | all but the newest have their image's tag in their name | [0040](adr/0040-give-versions-that-run-side-by-side-their-own-names.md) |
| Settings in a cluster's Secrets | `smm explain` reads them with your own access after a yes. The answer counts for seven days | [0041](adr/0041-read-a-clusters-settings-with-the-persons-own-access.md) |
| Cluster nodes | an ordinary pod on each node with one read-only folder, reporting through the cluster's collector | [0036](adr/0036-read-a-nodes-kernel-without-extra-rights.md) |
