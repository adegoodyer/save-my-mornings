# 0003 - Collectors answer fixed checks and never run commands

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the Claude page and git history

## Context

The server sometimes needs one more fact about a system that a snapshot cannot answer. The usual case is whether an optional feature is switched on, such as whether nginx has HTTP/3 enabled, which decides whether a vulnerability applies. The answer has to come from the system itself, through a collector (see [0002](0002-collectors-report-instead-of-stored-logins.md)).

If a collector accepted commands, a server that had been broken into could use it to control every system it watches. In early tests Claude was also allowed to write a command to find a missing detail and some of the commands it wrote would have started the program being checked.

## Decision

Claude and the server choose from a short, fixed list of read-only checks and cannot ask for anything else. The list is built into the collector, so even somebody who took over the server could not use it to run commands.

| Check | What it finds out |
| --- | --- |
| `package_version` | which version is installed |
| `setting` | the value of one named setting |
| `kernel_module` | whether a kernel module is loaded |
| `process_running` | whether a program is running |
| `listening_port` | whether a port is open |
| `cpu_feature` | whether the processor has a particular feature |

The `setting` check works for Apache, BIND, HAProxy, MySQL, nginx, PHP, PostgreSQL, Redis, Samba and the SSH server. It opens only their usual configuration files, returns the matching lines and refuses any setting whose name suggests a password, a key or a user. When a setting is not there it says which files it looked in and does not claim that it is switched off.

## Considered

- Letting Claude write a command to find a missing detail - not chosen because in early tests some of the commands would have started the program being checked.
- Collectors that accept commands from the server - not chosen because contact in both directions would then become remote control if the server were compromised.

## Consequences

- The same list is used when `smm explain` offers to look, with your own logins and when the server asks a collector. The server keeps a request open to the collector for up to 50 seconds at a time, because the server cannot connect to a collector itself.
- If no answer comes within 10 minutes the verdict stays inconclusive and says which check it was waiting for and the next run asks again.
- Adding a check or a program to `setting` means releasing a new collector, because the list lives in the collector.
