# 0004 - Ask Claude through Claude Code, not through the API

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the Claude page, the README and git history

## Context

`smm` hands a few jobs to Claude, Anthropic's AI model: naming software, searching the web, reading pages and above all assessing whether a vulnerability affects a system (see [How Claude is used](../claude.md)). Something has to run those requests and something has to pay for them.

## Decision

`smm` runs Claude Code, Anthropic's `claude` command-line tool, which you need to have installed. It runs the same command you would and uses whichever account you are logged in to. It never sees your login or stores a copy of it.

Each call is limited with options: `-p` asks one question and exits, `--tools ""` gives Claude no tools (a search uses `--tools WebSearch`), `--safe-mode` and `--strict-mcp-config` ignore your own Claude Code setup, `--no-session-persistence` keeps the exchange out of your other sessions and `--json-schema` makes Claude fill in a fixed set of fields. The command runs in an empty folder so there is nothing nearby to read.

## Considered

- Using Claude's API directly - not chosen because Claude Code works with the plan people already have and any way of logging in works.

## Consequences

- If `ANTHROPIC_API_KEY` is set, Claude Code uses that key and you are charged for it even when you are logged in to a plan, so the README tells you to unset it to use your plan.
- A plan has limits. When Claude cannot answer, the remaining vulnerabilities are listed as not assessed and the next check continues with them. The first check on one real setup asked 364 questions and a normal morning asks between 0 and 60.
- Pro, Max and Ultra plans are for personal use, so work systems need a Team or Enterprise plan or an API key.
- Running Claude Code from a server around the clock raised its own question, which [0022](0022-server-runs-claude-code-with-the-owners-own-login.md) records.
