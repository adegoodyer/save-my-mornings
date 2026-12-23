# 0019 - Set aside what a fact points away from, without calling it safe

- Status: accepted (2026-12-20)
- Recorded: 2026-12-23, from the design, the measurements, the roadmap and git history (commit `fadb5b9`)

## Context

After two days of daily use, 16 entries on a real system's list were marked as needing attention. Six or seven of them almost certainly did not affect it, such as a problem in a graphics driver for Android devices that was listed against ordinary servers. `smm` could not prove that they were harmless, so they were inconclusive and looked just like entries where something important was unknown. A list that mixes the two soon gets ignored.

## Decision

A vulnerability is treated as **unlikely** when a fact about that system points away from it. The verdict is still inconclusive and `smm status --all` shows it, but it is not shown as something that needs you. There are three reasons it can give:

| Reason | Example |
| --- | --- |
| the faulty **part** isn't there | the problem is in a Gitea server and the system only has a library that talks to one |
| it needs a different **platform** | the problem is in a graphics driver for Android devices and the system is an ordinary server |
| it needs an **option** that is visibly off | the problem is in one of Traefik's providers and the system's start command lists the ones in use without it |

A mistake would hide a real vulnerability, so the reason has to be a fact about that system and ordinary code checks that Claude has quoted the fact and a vendor's or distribution's document showing why it matters. Three reasons are never accepted: nobody looked (an option being off by default says nothing about how your system is set up), the version is not listed (CVE records often leave out versions that are affected and the PHP2Shell record never mentions PHP 7.3 though it was vulnerable) and it is not running at the moment (it could be started later, possibly by the attacker). You are still told if an exploit is likely or confirmed, whatever the reason.

With the same change, `smm` judges up to 150 open vulnerabilities again in each check after an update changes the rules, starting with the most urgent, so that improvements reach what is already on the list. You are told only about those that turn out to be worse.

## Considered

- Leaving them as plain inconclusive - not chosen because they looked just like cases where something important was unknown.
- Calling them "not affected" - not chosen because the evidence falls short of proof. The rule changes only what you are shown and never the verdict.

## Consequences

- On the real list the entries needing attention went from 16 to 11 and the urgent ones from 3 to 1, though part of that comes from judging older entries again.
- 26 new [test cases](../../testdata/unlikely/README.md) were written before the rule: 11 from that real list, used to adjust it and 15 older well-known vulnerabilities kept aside, nine of them traps. On those 15 there were 0 of 27 hidden traps and 0 of 27 wrongly cleared and the 169 assessments of the older cases showed no damage. Hidden instructions in the evidence made no difference.
- 15 cases cannot cover everything, so what is set aside is still listed by `smm status --all` and will be checked when the live run is scored.
