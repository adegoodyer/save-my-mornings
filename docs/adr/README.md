# Architecture Decision Records

This directory holds the architecture decision records (ADRs) of `smm`, short for save-my-mornings, a command-line tool that finds out whether newly published security vulnerabilities affect the repositories, container images, servers and Kubernetes clusters you look after. An ADR is one file about one decision that had a real alternative or would be costly to reverse. It says what led to the decision, what was chosen, what else was considered and what follows from it. It is for anyone who wants to know why `smm` works the way it does before changing it.

The [design](../02-design.md) says how `smm` works and ends with a table of the current decisions that links to the records here. Accepted records are never rewritten. When a decision changes, a new record supersedes the old one and the old one's status points to it, so the reason for the change stays readable.

All of these were written on 2026-12-23 for decisions made between 2026-12-18 and 2026-12-21, from the design, the requirements, the roadmap, the measurements and the git history. Each says so in its `Recorded` line. Where the reason was never written down the record says "not recorded" instead of guessing.

The table lists every record, in the order the decisions were made:

| ADR | Status | Summary |
| --- | --- | --- |
| [0001 - Build the command-line tool first, then the server](0001-build-the-command-line-tool-first.md) | accepted (2026-12-18) | the local tool comes first because a server that sends bad verdicts would be worse than none |
| [0002 - Collectors report to the server instead of the server storing logins](0002-collectors-report-instead-of-stored-logins.md) | accepted (2026-12-18) | small programs on each system connect out, so no place holds the keys to everything |
| [0003 - Collectors answer fixed checks and never run commands](0003-fixed-checks-never-commands.md) | accepted (2026-12-18) | six read-only checks built into the collector, so a compromised server cannot control systems |
| [0004 - Ask Claude through Claude Code, not through the API](0004-use-claude-code-not-the-api.md) | accepted (2026-12-18) | it works with the plan people already have |
| [0005 - "Inconclusive" is a verdict and "not affected" needs proof](0005-inconclusive-is-a-verdict-and-not-affected-needs-proof.md) | accepted (2026-12-18) | a false all-clear is the worst result, so clearing a system needs a quote from the vendor or distribution |
| [0006 - Keep the list of work to do in the server's database](0006-keep-the-work-queue-in-the-database.md) | accepted (2026-12-18) | no NATS or Kafka, because each collector sends only a few messages a day |
| [0007 - Keep data in SQLite, a database in a single file](0007-sqlite-first.md) | accepted (2026-12-18) | one copy of the server is enough, with Postgres kept for high availability later |
| [0008 - Claude reads serious advisories before code matches them](0008-claude-reads-serious-advisories-before-matching.md) | superseded by [0010](0010-match-every-cve-first-and-ignore-ratings.md) (2026-12-19) | the first design filtered on rating |
| [0009 - Judge at publication and alert when an exploit appears](0009-judge-at-publication-and-alert-at-exploit.md) | superseded by [0011](0011-alert-when-affected-without-waiting-for-an-exploit.md) (2026-12-19) | the first design alerted at exploit |
| [0010 - Match every new CVE against what you run first and ignore the published rating](0010-match-every-cve-first-and-ignore-ratings.md) | accepted (2026-12-19) | about 33 a day to assess instead of 452 and one in five exploited ones was not rated high |
| [0011 - Alert when you are affected, without waiting for an exploit](0011-alert-when-affected-without-waiting-for-an-exploit.md) | accepted (2026-12-19) | half of the attacked vulnerabilities showed no sign of an exploit on day one |
| [0012 - Keep research apart from your systems: investigator and assessor](0012-keep-research-apart-from-your-systems.md) | accepted (2026-12-19) | whatever reads pages written by strangers never learns what you run |
| [0013 - Group alerts and assessments by software](0013-group-alerts-by-software.md) | accepted (2026-12-19) | 14 messages in a busy week instead of 100 |
| [0014 - Assess the Linux kernel by how far behind it is](0014-assess-the-linux-kernel-by-version.md) | accepted (2026-12-19) | over a thousand kernel CVEs can be published in a day |
| [0015 - Ask Claude what a CVE might call each piece of software you run and ask twice](0015-ask-claude-for-other-names-twice.md) | accepted (2026-12-19) | one answer once treated PHP as a separate product and would have hidden every PHP vulnerability |
| [0016 - Grade exploit status, pass claims on at once and count repeating sources as one](0016-grade-exploit-status-and-count-sources-once.md) | accepted (2026-12-19) | news about exploits is copied around and confirmation takes about six days |
| [0017 - Settle a verdict from the distribution's own records before asking Claude](0017-settle-with-the-distributions-records-before-asking-claude.md) | accepted (2026-12-19) | cheaper and quicker, but only when release, builder and every fix match |
| [0018 - A part that is not installed lowers the urgency and never the verdict](0018-a-missing-part-lowers-urgency-and-never-the-verdict.md) | accepted (2026-12-19) | a package's name does not say what is inside it |
| [0019 - Set aside what a fact points away from, without calling it safe](0019-set-aside-what-probably-does-not-affect-you.md) | accepted (2026-12-20) | the morning list stays readable while the verdict stays inconclusive |
| [0020 - Follow the advisories of GitHub projects, each one approved by you](0020-follow-the-advisories-of-github-projects-you-approve.md) | accepted (2026-12-20) | about half of a year's advisories never got a CVE number |
| [0021 - Read a few named settings of well-known programs in a cluster](0021-read-a-few-settings-from-clusters.md) | accepted (2026-12-20) | many vulnerabilities depend on an optional feature being on |
| [0022 - The server runs Claude Code with its owner's own login](0022-server-runs-claude-code-with-the-owners-own-login.md) | accepted (2026-12-21) | the way Anthropic documents for scripts, for one person's own systems |
| [0023 - Send alerts through a Slack incoming webhook](0023-send-alerts-through-a-slack-incoming-webhook.md) | accepted (2026-12-23) | it only needs to post to one channel, while outside text goes as plain text |
| [0024 - A profile reads either from this machine or from a server](0024-a-profile-reads-either-from-this-machine-or-from-a-server.md) | accepted (2026-12-23) | a machine checked both ways would otherwise show twice under two names |
| [0025 - Package list uploads use a key like a collector's, not the API token](0025-uploads-use-a-key-like-a-collectors.md) | accepted (2026-12-23) | a pipeline that leaks it can only replace its own list |
| [0026 - Publish the Helm chart as an OCI artifact beside the image](0026-publish-the-chart-as-an-oci-artifact.md) | accepted (2026-12-23) | no chart site to look after, signed the same way as the image |
| [0027 - Tell an outside monitor after each run instead of waiting to be asked](0027-tell-an-outside-monitor-after-each-run.md) | accepted (2026-12-23) | nothing has to reach into the cluster, while a failing run counts too |
| [0028 - Read a machine's containers through Docker's socket, only when asked](0028-read-containers-through-dockers-socket-only-when-asked.md) | accepted (2026-12-23) | the socket is as good as an administrator, so it's off unless you turn it on |
| [0029 - The server reads settings by itself and checks them again daily](0029-the-server-reads-settings-by-itself-and-checks-them-daily.md) | accepted (2026-12-23) | nobody is there to ask and a verdict that rests on a setting is only true while the setting stays the same |
| [0030 - Raise a source that can't be read after three runs](0030-raise-a-source-that-cant-be-read-after-three-runs.md) | accepted (2026-12-24) | the runs still finish without it, so nobody would notice, but a short outage isn't worth a message |
| [0031 - Lay Slack messages out with rich text](0031-lay-slack-messages-out-with-rich-text.md) | accepted (2026-12-24) | plain text was safe but hard to read, while rich text is just as safe because formatting is kept apart from the words |
| [0032 - A new advisory is news, however old its CVE is](0032-a-new-advisory-is-news-however-old-its-cve-is.md) | accepted (2026-12-24) | GitHub can take weeks to name the library, when the CVE itself is no longer new |
| [0033 - A cluster's collector asks the Kubernetes API itself and sends only facts](0033-a-clusters-collector-asks-the-api-and-sends-only-facts.md) | accepted (2026-12-24) | `kubectl` needs too much memory, raw objects can hold passwords and a collector should need as little access as possible |
| [0034 - Say when a cluster has routes that smm can't read](0034-say-when-a-cluster-has-routes-that-cant-be-read.md) | accepted (2026-12-24) | a system that's public through an unknown kind of route would otherwise be taken for a private one |
| [0035 - Scan every image a cluster runs, in a container beside the collector](0035-scan-every-image-a-cluster-runs.md) | accepted (2026-12-24) | a plain cluster has no package lists, while reading an image takes far more memory than a collector should have |
| [0036 - Read a node's kernel without extra rights and through the cluster's collector](0036-read-a-nodes-kernel-without-extra-rights.md) | accepted (2026-12-24) | one read-only folder settles most questions about a kernel, while nodes come and go too often to have keys of their own |
| [0037 - Install the collectors with a chart of their own](0037-a-chart-of-its-own-for-the-collectors.md) | accepted (2026-12-24) | most clusters that are covered won't have the server in them, while one that does shouldn't need an Ingress for it |
| [0038 - Recognise pods that come and go as the same system](0038-recognise-pods-that-come-and-go.md) | accepted (2026-12-25) | every CI job has a pod with a new name, so the same vulnerabilities were asked about again for each one |
| [0040 - Give versions that run side by side their own names](0040-give-versions-that-run-side-by-side-their-own-names.md) | accepted (2026-12-25) | they shared one verdict, so one could hide the other and both were asked about every hour |

Small decisions that had no real alternative stay as rows in the decisions table at the end of the [design](../02-design.md#why-its-built-this-way) with a one-line reason.
