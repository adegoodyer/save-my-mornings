# 0013 - Group alerts and assessments by software

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the design's decisions table, the measurements and git history (commit `29d06da`)

## Context

Software often has many vulnerabilities at once and one upgrade fixes them all. Every match from one real week (2026-12-12 to 2026-12-18) came to 275. As messages that was 7 urgent and 7 in the morning, so 14 in a busy week, but without grouping it would have been 100. One day's 11 FFmpeg faults, for example, are fixed by one upgrade.

Assessing is costly too. A check on one real setup of 225 containers, its nodes, a server and a laptop made 364 Claude calls and took 9 minutes the first time. Assessing every container that differs in some way would have taken about 1,850 calls a week and sharing a verdict between containers with the same packages only brought that to about 800, because it is the versions that differ.

## Decision

- **Alerts** are grouped by software. Urgent ones are sent straight away with one message for each piece of software and everything else is collected into one message each morning. `smm check` and `smm status` also group by software.
- **Assessments** are made once for each piece of software, on the system that is easiest for an attacker to reach. If that one is affected or `smm` cannot tell, the others are assumed to be the same and say so. "Not affected" is never assumed this way, so in that case the next one is assessed too. Systems with exactly the same facts share one verdict.

## Considered

- One message for each vulnerability, as the first requirements asked for one for each exploit - not chosen because a busy week would have meant 100 messages instead of 14.
- Assessing every container separately - not chosen because it would have taken about 1,850 calls a week.

## Consequences

- The first check looks two days back and not a week (`--since` goes further), because 1,045 CVEs two days back needed 364 calls and 9 minutes, while a check minutes later needed 7 calls and 65 seconds.
- The same weak spot in fifty containers is one entry, which is easier to act on. "Not affected" is never carried across to the others, so a container that differs from the assessed one cannot be wrongly cleared.
- `smm status` takes 0.03 seconds because it reads the stored results.
