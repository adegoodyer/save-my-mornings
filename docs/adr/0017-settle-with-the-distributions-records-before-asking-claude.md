# 0017 - Settle a verdict from the distribution's own records before asking Claude

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the design, the Claude page, the measurements and git history (commits `6f204f9` and `704f93e`)

## Context

Linux distributions such as Debian, Ubuntu, Alpine, Wolfi, Red Hat and SUSE keep their own records of which versions have a fix. When one says that a vulnerability is fixed or does not apply, ordinary code can say so without asking Claude, which is quicker and cheaper. The risk is a wrong "fixed" that hides something real. In early tests a fix for Redis 6 nearly cleared Redis 7, because Red Hat ships both and records one of them differently. Code that dropped CVEs as fixed also made three real mistakes in the look back, such as OpenLDAP 2.6.10 against a fix of 0.9.34, which is the version of the LMDB library that comes with it.

## Decision

`smm` gives the verdict without asking Claude only when all of these are true:

- the record is about the same release of the same distribution
- the package was built by the distribution, because a package from nginx's own website can have a higher version number than Debian's and still lack the fix
- the installed version includes every fix listed for that release, because one release can carry two versions of the same software

Version numbers are compared the way each distribution's own tools compare them. Everything else goes to Claude, along with whatever the distribution said. A distribution's word on its own package is not used for the copy from another ecosystem: Debian's ruling on `pydantic` was wrongly used for the PyPI copy until the look back found it.

## Considered

Not recorded for the choice itself. The conditions above come from mistakes that the early tests and the look back found.

## Consequences

- In one week's 275 matches, 13 were settled by a distribution's own record.
- Some distributions, such as Photon and Amazon Linux, have no source yet, so their packages always need an assessment.
- If a source cannot be read or changes format it is recorded as a gap and never taken to mean that there is nothing to report.
