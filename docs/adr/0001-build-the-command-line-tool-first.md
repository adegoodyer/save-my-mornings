# 0001 - Build the command-line tool first, then the server

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the roadmap and git history

## Context

`smm` (short for save-my-mornings) finds out whether newly published security vulnerabilities affect the repositories, container images, servers and Kubernetes clusters you look after. The full plan has three parts: a command-line tool that you run yourself, a server that checks all the time and sends alerts to Slack and collectors that report on systems to that server.

The hardest question is whether Claude, Anthropic's AI model, can give verdicts that are good enough to trust. Everything else is ordinary engineering that only has value if that works.

## Decision

The command-line tool is built first and released as 1.0. It runs on your own machine with the logins you already have, needs no server and is useful by itself. The server and the collectors follow in phases 2 and 3 (releases 1.1 and 1.2), which the roadmap calls a plan that may change depending on what daily use of 1.0 shows.

Inside phase 1 the riskiest step comes first. Steps 1.1 to 1.4 test Claude's verdicts on real vulnerabilities such as PHP2Shell, Java4Shell and Dirty Wrap using made-up systems and step 1.4 is a "stop and decide" gate: the rest was only worth building if the scores passed.

## Considered

- Building the server and collectors first - not chosen because a server that sends bad verdicts automatically would be worse than no server at all, so it is better to find out first whether the verdicts can be trusted.

## Consequences

- The gate passed on 2026-12-19: no false "not affected" in 87 assessments of unseen vulnerabilities and 97% right or acceptable, against a pass mark of 85% (see the [measurements](../measurements.md#are-the-verdicts-good-enough)).
- The local command-line tool works alone, which is requirement R1 in the [requirements](../01-requirements.md) and it is the one part that does everything itself instead of being split between parts (see [0012](0012-keep-research-apart-from-your-systems.md)).
- Phase 1 is still waiting for two weeks of daily use and the acceptance tests, so the server work started (2026-12-22) before release 1.0 rather than after it. The [roadmap](../04-roadmap.md) shows where each step stands.
