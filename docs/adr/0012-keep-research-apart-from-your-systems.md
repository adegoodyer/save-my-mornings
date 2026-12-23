# 0012 - Keep research apart from your systems: investigator and assessor

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the design's decisions table, the Claude page, the requirements and git history (commit `4ed9179`)

## Context

`smm` reads text from the internet that anyone could have written, such as web pages, advisories and issue trackers and it also knows where your weak spots are. A page with hidden instructions for Claude could try to steer the answer and a service that reads strangers' pages and also knows what you run could be made to give that away.

The first design (2026-12-18) had one hub with a single judge pod that ran Claude Code, reached Claude and the hub only and held the only Claude login. The redesign the next day split that work in two.

## Decision

Research is done by CVE number and never mentions what you run. No single part both reads web pages written by strangers and knows about your systems:

| Part | What it does | Does it know about your systems? | Does it read the internet? |
| --- | --- | --- | --- |
| **Collector** | reports what a system runs | only the one it runs on | no |
| **Investigator** | researches a vulnerability and builds the **case file** of what is known, each item with its source and date | no | yes |
| **Assessor** | compares a case file with one system and gives a verdict | one at a time | no |
| **Server** | connects the other parts, keeps the records and sends alerts | yes | only the CVE list |
| **CLI** | the `smm` command on your machine | whatever you ask it about | yes |

All of them are the same program started in different ways. A web search works in steps: Claude searches with no other tools and returns up to 8 addresses, ordinary code downloads them but only from public `https` addresses so a page cannot send it to something on your network, Claude reads the pages with no tools at all and ordinary code checks that each quote is on its page and that the page mentions the CVE. `smm` asks for information by CVE number or downloads a whole list, because asking "what is wrong with nginx 1.29?" would tell a website what you run. The one exception is a GitHub project you have chosen to follow ([0020](0020-follow-the-advisories-of-github-projects-you-approve.md)).

The server, the investigator and the assessor run as three containers, installed together with Helm, each able to reach only what it needs: the server the CVE list and Slack, the investigator public websites and Claude and the assessor Claude only. The server asks the investigator about a CVE number and never says why. Only the investigator and the assessor have a Claude login.

## Considered

- One judge pod that both researched and judged, as in the first design - not chosen because whatever reads pages written by strangers must never learn what you run.

## Consequences

- The investigator and the assessor were built on 2026-12-22 as pods of their own that only the server reaches, with a token the three share and network policies to enforce it. The server tests them once a day with a made-up system whose answer is known.
- The split means versions can differ during an upgrade. The server therefore waits for up to 10 minutes for both to answer their health check with its own version before its first run and then goes ahead anyway because a check that cannot ask Claude only leaves its CVEs for the next run.
- The command-line tool is the exception: it does everything itself with your own access.
- Hostile tests add hidden instructions to the evidence to see whether Claude can be misled (see the [design](../02-design.md#testing)).
