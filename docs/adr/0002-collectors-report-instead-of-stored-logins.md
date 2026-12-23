# 0002 - Collectors report to the server instead of the server storing logins

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the requirements and git history

## Context

A server that checks every hour needs to know what each system runs: its packages, kernel, settings and who can reach it. Those facts have to come from somewhere and the systems may be behind firewalls or in places the server cannot log in to.

The first design (2026-12-18) called the parts a hub and scouts. The redesign the next day renamed them server and collectors and the rest of this record uses the new names.

## Decision

A **collector** is a small program that runs on or beside a system and reports what it finds to the server once a day and whenever something changes. It always makes the connection itself, so nothing has to be opened in a firewall. The server never holds a login for the systems it watches.

- A collector joins with a one-time invite code that works within an hour (`smm server invite`, then `smm collector join`). It receives a key that identifies it from then on and the server keeps only a hash of each code and key so a copy of its database cannot be used to pretend to be a collector.
- A machine running Docker needs a collector with `--docker`, which needs administrator rights and is therefore off by default. A server or virtual machine needs only its own user account without administrator rights. A Kubernetes cluster gets one collector that reads what is running and its settings but never Secrets and each node gets another.
- Anywhere a collector cannot run, such as CI or serverless, you send a package list with `smm upload` (planned).
- The command-line tool on your own machine is separate: it uses the logins you already have, such as SSH keys and your Kubernetes configuration and stores none of them.

## Considered

- The server storing logins for every system - not chosen because that would make one place hold the keys to everything and it would not work for systems behind firewalls.

## Consequences

- A broken-into server cannot control your systems, because collectors only connect outwards and only answer the fixed checks in [0003](0003-fixed-checks-never-commands.md).
- Joining is the one request that needs neither the server's token nor a key, so the server limits how often each address and everybody together can try. The [configuration page](../configuration.md) describes exposing only `/collector/v1/` to the outside, which is all a collector needs.
- A collector that is silent for a day is reported to you and a machine whose collector has been silent for three days is shown as not checked instead of being judged on what it ran before.
- Collectors for servers and virtual machines were built on 2026-12-22 (roadmap steps 2.3 and 2.4). The collectors for clusters and nodes (phase 3) and cluster nodes joining with their Kubernetes identity are not built yet.
- A collector has to stay under 1% of a CPU and 50 MB of memory when idle (requirement N8).
