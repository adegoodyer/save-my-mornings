# 0022 - The server runs Claude Code with its owner's own login

- Status: accepted (2026-12-21)
- Recorded: 2026-12-23, from the design, the requirements (open question Q3), the roadmap and git history (commit `2a2b49d`)

## Context

The investigator and the assessor ask Claude their questions the same way as the command-line tool, by running Claude Code ([0004](0004-use-claude-code-not-the-api.md)). Running it on a server around the clock raised the question of whether Anthropic's rules allow that with a Claude plan. Anthropic's rules for Claude Code, its authentication guide and its Consumer Terms were read for this. The design dates the reading 2026-12-22 but the answer was committed on 2026-12-21, which is the date used here. This is not legal advice, but it is how the server is designed as a result.

## Decision

The server may use a plan, but only the way Anthropic documents for scripts and other places where nobody is there to log in:

- **Claude Code as Anthropic publishes it.** The containers run the unmodified `claude` command. Its licence reserves all rights to Anthropic, so the `smm` image does not include a copy. The chart installs a pinned release with Anthropic's installer when a container starts and checks it against Anthropic's list of checksums, then runs it with updates, telemetry and error reports turned off.
- **Your own login, made with Anthropic's tool.** You create it with `claude setup-token`, which Anthropic describes as being for "CI pipelines, scripts, or other environments where interactive browser login isn't available". It lasts a year and you put it in a Kubernetes Secret yourself. `smm` never asks for your Claude password and never handles the sign-in, because Anthropic does not allow other software to do that. The server tells you a month before the login runs out.
- **One person's plan for that person's systems.** The Consumer Terms do not allow a plan's login to be shared with anyone else.
- **Personal use on Pro, Max and Ultra.** Those plans come under the Consumer Terms, which in the UK include a clause that you agree not to use the services for commercial or business purposes. Team and Enterprise plans and API keys are meant for work, so use one of those for an employer's systems. This applies to the command-line tool as much as to the server.
- **Ordinary amounts.** Anthropic says that a plan's limits assume ordinary, individual usage. A server that checks every hour only looks at what is new each time, so it asks about as many questions in a day as one morning check.

The chart also accepts an API key in place of a plan's login.

## Considered

- An API key from the Claude Console - kept as an option for anyone who does not want to rely on the point the rules leave open. The Consumer Terms forbid using the services "through automated or non-human means" except with an API key or where Anthropic "otherwise explicitly permit[s] it". Anthropic's own instructions for `claude setup-token` describe this kind of use, which is the permission the server relies on, but the terms do not mention it by name. A server several people use, one of the ideas for [later](../04-roadmap.md#later), would need an API key.
- A copy of Claude Code inside the `smm` image - not chosen because of its licence.
- `smm` handling the sign-in itself - not chosen because Anthropic does not allow other software to do that.

## Consequences

- The question is answered in the [requirements](../01-requirements.md#open-questions) as Q3: yes, with the owner's own login from `claude setup-token` for that person's own systems.
- If a plan's limit is reached the server reports what it could not assess and continues later, as the command-line tool does.
- Anybody who offers Claude Code as part of their own product or service has to accept Anthropic's Commercial Terms. That does not apply when you install `smm` yourself, but it would apply if somebody ran `smm` as a service for other people.
- The server runs a self-test with a made-up system when it starts and daily, so `/healthz` shows you when the Claude login stops working.
