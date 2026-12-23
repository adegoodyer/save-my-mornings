# 0018 - A part that is not installed lowers the urgency and never the verdict

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the design, the measurements and git history (commit `79e5db4`)

## Context

Linux distributions often split one piece of software into several packages. Kerberos, a system for logging in to networks, has separate packages for its server and for the library that other programs use to talk to it. When the server has a vulnerability the distribution lists every package, so a machine that only has the library looks vulnerable too. About two thirds of the verdicts that were still inconclusive in one real week had only a helper installed and not the part with the fault, such as `qemu-img` without any virtual machines or the LXD installer without LXD and no source can settle that.

## Decision

The collectors list what else is installed from the same source. If the vendor says that the problem is in a part that is not on that list, the verdict says so and you are not alerted. The answer can never be "not affected" on the strength of that list, whatever Claude says, because a package's name does not always tell you what is inside. SUSE has a package called `qemu-block-dmg` for reading a type of disk image, but another package can read them without it.

## Considered

- Treating a missing part as proof that the system is safe - not chosen because names cannot be trusted. In real packages from SUSE and Alpine a name that fits better was not installed but the faulty code was, so half of the [14 unseen cases](../../testdata/parts/README.md) are traps of that kind.

## Consequences

- In 79 of the 275 matches in the measured week the part with the fault did not seem to be installed, so nobody is alerted about those. The morning message got a third shorter, but there is still one every morning.
- Inconclusive verdicts hardly moved (147 to 146), on purpose, because the list is a hint and cannot clear anything. It also corrected two verdicts that had missed an installed library.
- Scored on the 14 cases three times each, there were 39 right, 3 acceptable and no real fault hidden and no false all-clear. One later change was needed because the list was being quoted for verdicts it had nothing to do with.
- The same rule applies to a project's advisories where code is reused in another program: Prometheus contains some of Alertmanager's code but does not run Alertmanager's server, so the verdict is inconclusive and listed as something that can wait.
