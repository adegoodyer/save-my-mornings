# 0030 - Raise a source that can't be read after three runs

- Status: accepted (2026-12-24)

## Context

The server, `smm server`, checks every hour whether new vulnerabilities affect your systems. It reads several public sources to do that. The CVE list says what's new and a run fails without it. The others add to it: OSV, a public database of vulnerabilities in open source libraries, says which library versions are affected, for example, while Debian's security tracker does the same for Debian's packages.

A run carries on when one of those others can't be read, because the rest is still worth checking. It notes the gap, which `smm server status` shows. Nothing was sent, though. When we blocked four of them in an acceptance test, Slack said that nothing needed attention while a vulnerable library could have been missed. The requirements ask that you find out when a source stops working.

## Decision

The server notes for each source whether its site gave a usable answer during a run. After three runs in a row without one, it raises a problem with `smm` itself: one message when it starts, with what could be missed and what to check, then one when it stops.

- One answer is enough for a source to count as working, even if other requests to it failed. "Page not found" is an answer too.
- A run that didn't ask, because the copy from last time was still fresh, doesn't count either way.
- A run that failed as a whole adds nothing to the count, because failing runs are a problem of their own and usually have the same cause.
- The count is kept in the database, so a restart doesn't start it again.

## Considered

- A message for every gap a run notes - not chosen because gaps include things that fix themselves within the hour, such as one page that timed out. Their wording also changes from run to run, so telling whether one was already sent would be guesswork.
- Failing the run when any source can't be read - not chosen because one site being down would stop the checks that don't need it.
- A message after the first run that couldn't read a source - not chosen because public sites are often down for a few minutes and there's nothing for you to do about it.

## Consequences

- You hear about a broken source about two hours after the first run that couldn't read it, with the default of a run every hour.
- A source that answers some requests and refuses others isn't raised. GitHub does this when its hourly limit is used up partway through a run. `smm server status` still shows the gap.
- A source that answers with something `smm` can't read, such as a changed format, isn't raised either. That shows as a gap too.
- Only the server's own requests count. The investigator, which researches each CVE in a pod of its own, notes what it couldn't read in that CVE's evidence.
