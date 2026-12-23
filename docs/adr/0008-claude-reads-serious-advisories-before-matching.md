# 0008 - Claude reads serious advisories before code matches them

- Status: superseded by [0010](0010-match-every-cve-first-and-ignore-ratings.md) (2026-12-19)
- Recorded: 2026-12-23, from the first design (commits `3f29800` and `2497603`), the requirements at that time and git history

## Context

About 700 CVEs are published each day and only a few concern any one person. The first design needed a way to decide which ones deserved attention. It called a vulnerability **serious** when it was rated high or critical or had a known exploit and it relied on Claude to know which names a vulnerability might go under.

## Decision

Claude reads each serious advisory once. It gives the names of the software to look for and what else matters, such as "only with HTTP/3 on". Ordinary code then drops what you do not run by looking for those names in package, source package and image names. The requirement at the time (F2) was to judge serious ones when they were published, without waiting for an exploit.

## Considered

- Matching with code alone - not chosen because it would miss names that nobody thought of.

## Consequences

- Replaced the next day. The measurements taken on 2026-12-19 showed that a filter on rating would have missed about one in five of the vulnerabilities that attackers went on to use and that matching in code first leaves few enough for Claude to read. [0010](0010-match-every-cve-first-and-ignore-ratings.md) records the replacement and its numbers.
- The idea of asking Claude for names stayed, but for the software you run instead of for each advisory. That is [0015](0015-ask-claude-for-other-names-twice.md).
