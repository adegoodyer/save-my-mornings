# Security policy

## Supported versions
- nothing is released yet; once it is, only the latest release gets security fixes

## Reporting a vulnerability
- report it privately through [GitHub security advisories](https://github.com/adegoodyer/save-my-mornings/security/advisories/new), not as a public issue
- include the version, your operating system and steps to reproduce
- leave out credentials, facts about real systems
- expect a reply within 7 days

Problems in the design count too.

## In scope
- text from an advisory, source or system that makes `smm` run something, reach something, or say "not affected"
- a "not affected" verdict without evidence for it
- a collector doing anything beyond its fixed checks, or a way for the server to control a system
- a collector joining without a valid code, or one posing as another
- the investigator learning what your systems are or run, beyond the CVE numbers it's asked about
- one profile's data, login or alerts reaching another
- exposure of logins, passwords or facts: in output, logs, alerts or what is sent to Claude
- `smm` changing a system
- text from outside that can control the terminal

## Out of scope
- vulnerabilities `smm` finds in other software: report those to whoever makes it
- vulnerabilities in Claude or Claude Code: report those to [Anthropic](https://code.claude.com/docs/en/legal-and-compliance#security-vulnerability-reporting)
- a wrong verdict that shows its evidence: open an issue, they're the most useful kind
