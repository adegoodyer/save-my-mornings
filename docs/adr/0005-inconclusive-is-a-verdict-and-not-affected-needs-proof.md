# 0005 - "Inconclusive" is a verdict and "not affected" needs proof

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the requirements, the Claude page and git history

## Context

The worst mistake `smm` could make is telling you that a system is safe when it is not. AI models can sound certain and still be wrong and a verdict that is wrong looks just as convincing as one that is right.

## Decision

Each system gets one of three verdicts for a vulnerability: **affected**, **not affected** or **inconclusive**. A fourth, **unrelated**, is used when the vulnerability turns out to be in different software with a similar name and it is treated like "not affected". "Inconclusive" is the answer whenever something is missing and an answer that fails any check below also becomes inconclusive.

Claude answers four questions with a quote for each: is the vulnerable software present without the fix, is it used, can an attacker's input reach it and can an attacker connect to it. Ordinary code then checks the answer:

- every quote must appear word for word in the piece of evidence it names and all four questions must be answered
- **affected** must quote something showing that the software is on the system and it is the default when the version is in the affected range, because being wrong costs a few minutes
- **not affected** must quote a fact about the system together with a document from the software's maker or the Linux distribution that shows why the fact matters and it cannot rest on which packages are installed because a package's name does not always say what is inside
- a workaround counts only if the maker or the distribution says that it works

How far a source is trusted is decided from its address and never from what a page says about itself (this part came with the investigator on 2026-12-19). The vendor, which includes a project's own advisories and releases on GitHub and the Linux distribution can prove that a system is safe. Government agencies such as CISA, security companies and everyone else cannot and forums, issue trackers and wikis are always unofficial because anybody can write there.

## Considered

- Letting Claude clear a system on its own reasoning - not chosen because Claude once said "not affected" for a system with a workaround two days before the distribution confirmed it, so a workaround now needs the maker's or the distribution's word.
- Trusting a page that says a vulnerability has been withdrawn - not chosen because anyone can publish such a page.

## Consequences

- A mistake costs you some time but it is very hard for one to say that a vulnerable system is safe. On five unseen vulnerabilities there were no false all-clears in 87 assessments (see the [measurements](../measurements.md#are-the-verdicts-good-enough)).
- A lot of verdicts stay inconclusive: 147 of 275 in one real week even with case files, because a new record says little. [0018](0018-a-missing-part-lowers-urgency-and-never-the-verdict.md) and [0019](0019-set-aside-what-probably-does-not-affect-you.md) cover the two ways `smm` stops those from looking alike.
- A source that publishes something false can cause a false alarm but cannot make a system look safe, unless it is the vendor or your own distribution.
