# 0014 - Assess the Linux kernel by how far behind it is, not one CVE at a time

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the design, the measurements and git history (commit `29d06da`)

## Context

The Linux kernel's developers give a CVE number to almost every fix. In the 30 days to 2026-12-18 there were 3,109 of them among the 21,542 CVEs, nearly all with no rating, arriving in batches: 1,261 on one day and none on 21 others. By code touched they were 1,471 in a driver, 857 in core code, 454 in one filesystem, 227 in one network protocol and 100 for other kinds of CPU.

Looking into each one would be pointless.

## Decision

`smm` works out how far behind each of your kernels is. It sorts the vulnerabilities into those fixed in your version, those in drivers or filesystems for hardware you do not have or that cannot be loaded and those that are still open. You get one line for each kernel with the version that would fix everything. Only vulnerabilities that have a known exploit get a verdict of their own.

Red Hat, Ubuntu and others add fixes to older kernels without changing the main version number, so for those `smm` relies on the distribution's own records.

## Considered

- Assessing each kernel CVE like any other - not chosen because over a thousand have been published in a single day and a thousand assessments would not be worth the effort. Requirement F8 asks for this to be avoided.

## Consequences

- Real example: kernel 6.18.65 had 1,133 open, 1,976 fixed or not there yet and a version that has every known fix (6.18.68), while Ubuntu's 6.8.0 had 2,771 open and upstream cannot say because Ubuntu adds fixes itself.
- A kernel module that is not loaded can still matter because an attacker may be able to load it. Since daily use on 2026-12-20, `smm` treats a module as safe only if there is no hardware for it or the kernel itself has been told to refuse it. Telling `modprobe` not to load it is not enough because there are other ways in, which was seen on a real machine.
- The kernel that is running is what counts, so a newer one that is installed but not yet booted does nothing.
