# Changelog

## [Unreleased]

### Added
- `smm check`: finds what came out since last time and gives a verdict on whatever you run. `smm status` shows what still needs you and `smm history` how each one went. They print JSON, Markdown and SARIF too
- `smm explain <CVE>`: checks whether one CVE or GitHub advisory affects this machine, a server over SSH, a cluster, a repository or an image. It gives a verdict for each with the reason, the fix and, with `--evidence`, what it rests on
- `smm config`: a settings file with your systems and Claude login in profiles. `init` sets it up by asking, `list` shows where each setting comes from
- `smm doctor`: finds what would stop `smm` from working and says how to fix it
- `smm sources`: follows the security advisories that projects publish on GitHub, because about half of them never get a CVE number and so aren't in the public CVE list. `smm sources suggest` finds projects worth following based on what you run
- a Claude Code skill to ask about your vulnerabilities in chat, such as "which CVEs affect my infrastructure?". It answers from what `smm` has already found
- `smm mute`: hides something you've dealt with. It comes back when there's a fix, when it gets worse or when the time is up
- `smm server` and its Helm chart, the start of the server: it reads the CVE list every hour, keeps its data in one SQLite file on a volume and answers a health check and an API that needs a token. Each change on `master` gets a signed container image
- the server's investigator and assessor, in pods of their own that only the server reaches. They download a pinned release of Claude Code from Anthropic when they start and check it against Anthropic's checksums. The server tests them once a day with a made-up system and can build a case file for any CVE through its API
- a collector on a machine with snaps no longer reports every 15 minutes. It watched snapd's `state.json`, which snapd rewrites whenever the collector asks it for the snaps. It now watches the names in `/var/lib/snapd/snaps`
- a `heartbeat.url` that isn't an `https://` address no longer stops the server. It runs without a heartbeat and raises it as a problem, without ever showing the value
- alerts about smm itself: a quiet collector, failing runs, Claude not answering and an out-of-date collector, each sent once when it starts and once when it stops with what to do. `smm server status` and `/healthz` list them. `heartbeat.url` tells an outside monitor after each run, from a Secret in the chart (ADR 0027)
- the Helm chart is ready for others: each release publishes it to `oci://ghcr.io/adegoodyer/charts/smm`, signed and attested. A schema checks its settings, it makes the API token itself when you don't give one and `helm test` asks the health check. CI installs it on a throwaway kind cluster (ADR 0026)
- `smm upload`: a CycloneDX package list from somewhere a collector can't run, such as CI, sent with a key like a collector's and checked every hour like any machine (ADR 0025)
- `smm login`: a profile reads from a server, so that `status`, `history`, `explain`, `mute` and `unmute` show and change what its collectors report. `explain` runs on the server and asks collectors for settings itself. `smm logout` undoes it (ADR 0024)
- alerts in Slack: urgent entries straight away with one message for each piece of software, while anything marked soon goes in one message when quiet hours end. Nothing is sent twice unless it gets more urgent or a fix arrives. The first time sends one summary. Text from advisories is shown as plain text so it can't mention anyone or hide a link. The chart's `slack.webhookSecret`, the `alerts.*` settings and `smm server test-alert`
- the line about each kernel says which days it counts, "published or updated since 22 December", instead of "recent". The count is of faults since the last check, which can be 2 one day and 553 the next because the kernel's CVE team publishes in batches
- reaching the server from outside: a section on the configuration page about exposing only `/collector/v1/`, the chart's `collectorIngress` for that path on its own hostname and the `server.trusted_proxies` setting. The server now only believes `X-Forwarded-For` from those proxies when it limits attempts to join
- packages for the collector: `.deb`, `.rpm` and `.apk` for amd64 and arm64, signed with the rest of each release. They add the `smm` user, `/var/lib/smm` for the key and the `smm-collector` service, which stays off until the machine has joined. `task packages` installs each one in a clean container in CI
- the server waits for the investigator and the assessor to run its own version before its first run and self-test. `smm server status` and `/api/v1/runs/latest` show how many questions the last check asked Claude and how many were asked in the last 24 hours
- collectors report: `smm collector run` sends the server what a Linux machine runs, daily and whenever its packages change. It answers the server's questions about settings from the fixed list. The server checks those machines every hour with the same engine as `smm check` and `smm server status` shows the result. A collector can send extra headers for an access proxy in front of the server and uses `HTTPS_PROXY`
- joining: `smm server invite <name>` makes a code that works once within an hour, `smm collector join <server> <code>` turns it into a key that only the collector holds and `smm server collectors` and `smm server remove` list and remove them. The server keeps only hashes of codes and keys and limits how often joining can be tried
- requirements, design, acceptance tests and roadmap, for a local CLI first, then a server with collectors
- how Claude is used, the measurements behind the design, a walkthrough and the configuration
