# 0025 - Package list uploads use a key like a collector's, not the API token

- Status: accepted (2026-12-23)

## Context

Some systems can't run a collector, which is `smm` running on a machine and reporting what it runs to the server. A CI pipeline, a serverless function or a vendor's appliance has no machine that stays up. For those, `smm upload` sends the server a package list instead: a CycloneDX document, which is an open standard for listing the software in an application that tools such as Syft, Trivy and cdxgen write.

Something has to prove that an upload is allowed. The server has two kinds of credential. The API token is what you use from your own machine. It can read every result, which is a list of weak spots. It can also invite and remove collectors. A collector's key belongs to one collector, can only send that collector's own reports and is cancelled with `smm server remove`.

An upload usually comes from CI, where the credential sits in the pipeline's secrets. Anyone who can change the pipeline or a dependency it runs could read it.

## Decision

Each system that uploads joins like a collector and gets a key of its own. You make a code with `smm server invite <name>` and turn it into a key once on your own machine with `smm collector join ... --file <name>.json`, then keep that file as a secret in CI. `smm upload <list> --file <name>.json` sends the list with that key. The key can only replace that system's own list. `smm server remove <name>` cancels it at once.

An uploaded list holds until the next upload replaces it, however old it is, because it describes a release that's still running. A collector's report counts as out of date after three days, because the machine should report daily.

## Considered

- The API token - not chosen because a pipeline that leaked it would give away every result and the power to add and remove collectors, when it only needs to send one list.
- A separate kind of upload token - not chosen because a collector's key already does exactly this: it belongs to one name, can only send that name's data and can be cancelled. A second kind would add code and another thing to explain.

## Consequences

- A leaked key lets someone replace that one system's list, which could hide its vulnerabilities until you notice. `smm server collectors` shows when each list was last uploaded. Removing the key stops it.
- Uploaded systems appear in `smm server collectors` with the other collectors, marked as package lists.
- An uploaded system has no machine to ask, so the fixed checks can't run. A verdict that needs a setting stays inconclusive and says why.
