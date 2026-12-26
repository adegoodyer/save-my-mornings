# Developing smm
- [Layout](#layout)
- [Tasks](#tasks)
- [Rules](#rules)
- [Releasing](#releasing)
- [Dependencies](#dependencies)

## Layout
```
cmd/smm/             terminal, signals, version -> internal/cli
internal/
  assess/            the assessor: its rules for Claude and the code that checks the answer
  claude/            runs Claude Code with no tools or only web search. Also installs a release of it for the server
  cli/               the commands
  collect/           what a repo, image, Linux machine or cluster runs
    show/            prints it, for trying things out
  config/            the settings file: every setting is in settings.go
  cve/               reads CVE records
  doctor/            sees that everything smm needs works
  investigate/       builds case files: distributions' fixes, exploit status, web pages
    show/            prints one, for trying things out
  lookback/          checks smm against answers that are known by now: old CVEs and what daily checks said
  match/             which CVEs name something that runs, with the Linux kernel apart
    measure/         counts them on real data, for docs/measurements.md
    pairs/           checks known packages and records match
  replay/            loads the replay cases and refuses mistakes in them
    score/           runs the assessor on them
  store/             the database: verdicts, runs and what code dropped
  triage/            joins them all up: one CVE or everything new to a verdict for each system
  ask/               tries out the Claude Code skill on made-up systems
  server/            the server with its hourly run and HTTP API, plus the investigator and assessor it calls
charts/smm/          the Helm chart for the server
  smm-collector/     the Helm chart for what reports a cluster
Dockerfile           the server's image, built by .github/workflows/image.yml
docs/                requirements, design, acceptance tests, roadmap
  images/src/        the script that draws the diagrams
plugin/              the Claude Code plugin, with the skill that answers questions in chat
.claude-plugin/      makes this repository a place to install the plugin from
scripts/             checks for the docs, comparison with other scanners
testdata/replay/     past vulnerabilities, hour by hour, to tune the assessor
testdata/parts/      faults in one part of a package that's split up, with traps
testdata/unseen/     others it wasn't tuned on, to score it
tools/               go.mod of its own that pins govulncheck
```

## Tasks
Needs [mise](https://mise.jdx.dev), which installs the rest from [mise.toml](mise.toml), plus Python 3 for the docs.

```bash
task check               # everything CI runs - before pushing
task build               # bin/smm
task install             # ~/go/bin/smm
task diagrams            # after changing docs/images/src/diagrams.py
task chart               # lint the Helm chart and render it with every option on
task release:snapshot    # the release archives and packages, in dist/
task packages            # the same, then installs each package in a clean Debian, Rocky Linux and Alpine container (needs Docker)
task chart:install       # installs the chart on a throwaway kind cluster with an image from this checkout, then helm test (needs Docker)
task test:cluster        # installs both charts on a plain throwaway kind cluster of three nodes, then adds a fourth (needs Docker)
task facts -- -names nginx nginx:1.29.3   # what's collected from an image or folder
task facts -- -names linux -modules tls local   # ... or a machine: local or ssh:<host>
task facts -- -names nginx k8s:<context>        # ... or a cluster
task casefile -- CVE-2025-49844             # what public sources say. Add -research to search, with Claude
task lookback -- ~/.local/state/smm/<profile>   # score what daily checks said
task names               # known packages against what CVE records call them. One Claude call
task replay              # score the assessor. Uses your Claude login, about 26 calls
task ask                 # try out the Claude Code skill. Uses your Claude login, 8 questions
```

## Rules
- write the test first. Run a whole command, as `internal/cli/cli_test.go` does
- results go to standard output, messages to standard error
- exit codes: `0` nothing needs action, `1` something does, `2` couldn't do it. A mistake is never `1`
- `internal/collect/machine.sh` only reads, without root, in any `sh`. Try a change on Debian, Alpine and a Red Hat system
- test data is made up. Never save a real cluster's or machine's answer in the repo
- tests never call Claude or the internet. `task replay` does: run it after changing anything in `internal/assess`, then again with `-- -cases testdata/parts/unseen -runs 3`. Run `task names` after `internal/match`
- after changing the [skill](plugin/skills/ask/SKILL.md) or what `smm status` and `smm history` print, run `task ask -- -runs 2`. To try it in a session of your own: `claude --plugin-dir plugin`
- a source that fails or changes its form has to show as a gap. Never read it as empty
- a new way to say "not affected" needs a test for each way it could be wrong
- dropping a CVE for its version happens without anyone seeing it. When in doubt, don't drop it
- never change a replay case's expected verdict to match what Claude said
- a new [replay case](testdata/replay/README.md) needs dated sources. Never guess when something became public
- a new requirement needs an acceptance test. `task docs` checks

## Releasing
1. rename `[Unreleased]` in the changelog to the version, such as `## [0.1.0] - 2027-01-31`, then start a new one above it
2. if anything in `plugin/` changed, raise `version` in `plugin/.claude-plugin/plugin.json`, as nobody gets the change without that
3. set `appVersion` in the `Chart.yaml` of `charts/smm` and `charts/smm-collector` to the version and raise each chart's own `version`
4. merge, then tag `v0.1.0` and push the tag. The workflow builds it, with that section as the notes
5. check the signature on a download: `gh attestation verify <archive> -R adegoodyer/save-my-mornings`. To check the image: `gh attestation verify oci://ghcr.io/adegoodyer/save-my-mornings:0.1.0 -R adegoodyer/save-my-mornings`

Every change on `master` also gets an image, `ghcr.io/adegoodyer/save-my-mornings:sha-<commit>`, signed the same way, so the server can be tried before a release.

## Dependencies
- [renovate.json](renovate.json) covers Go modules, `mise.toml`, `tools/go.mod`, the GitHub Actions and the Dockerfile's base images
- merged once CI passes, 3 days after the upstream release. Majors are merged by hand
- GitHub Actions are pinned to a commit, not a tag
