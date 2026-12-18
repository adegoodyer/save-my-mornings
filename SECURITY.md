# Security policy

## Supported versions
- nothing is released yet; once it is, only the latest release gets security fixes

## Reporting a vulnerability
- report it privately through [GitHub security advisories](https://github.com/adegoodyer/save-my-mornings/security/advisories/new), not as a public issue
- include the version, your operating system and steps to reproduce
- leave out credentials, inventories and real target names
- expect a reply within 7 days

Problems in the design count too.

## In scope
- text from an advisory, source or target that makes `smm` run something, reach something, or say "not affected"
- a "not affected" verdict without evidence for it
- one profile's data, login or alerts reaching another
- exposure of credentials or inventories: in output, logs, alerts or what is sent to Claude
- `smm` changing a target
- text from outside that can control the terminal

## Out of scope
- vulnerabilities `smm` finds in other software: report those to whoever makes it
- vulnerabilities in Claude or Claude Code: report those to [Anthropic](https://code.claude.com/docs/en/legal-and-compliance#security-vulnerability-reporting)
- a wrong verdict that shows its evidence: open an issue, they're the most useful kind
