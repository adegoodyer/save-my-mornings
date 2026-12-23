# 0015 - Ask Claude what a CVE might call each piece of software you run and ask twice

- Status: accepted (2026-12-19)
- Recorded: 2026-12-23, from the Claude page's list of early tests, the measurements and git history (commit `29d06da`)

## Context

The same software goes by different names. OpenSSL is installed as `libssl3` on many systems and a CVE record may call it either. A name that is missed is the one mistake nobody would notice, because it means hearing nothing about that software.

## Decision

The first time `smm` sees a piece of software, it asks Claude what a CVE record might call it and keeps the answer. It asks twice and uses both answers. Common programs such as PHP and Node.js are built in. Names of images from a private registry are never sent and libraries are not sent to Claude at all. The packages inside an image are named as well as the image itself.

## Considered

- Asking for every name a vulnerability in PHP might appear under - not chosen because Claude gave more than 100 names but not `php7.3`, the one that mattered. Asking Claude to name what you run, not what is in each advisory, starts from the software you actually have.
- Asking once what `php-fpm`, a part of PHP, might be called - not chosen because one answer treated PHP as a separate product, which would have hidden every PHP vulnerability and PHP2Shell with it. Asking twice and combining the answers, with the common programs built in, fixed it.

## Consequences

- Claude was asked once for the names of 1,151 packages and answered in 51 seconds. The other 3,800 or so are libraries, which were not thought to need it.
- In a test, Claude was given 20 package names three times and the answers were checked against 16 real CVE records. 15 matched every time, such as `libssl3` to "OpenSSL" and `openjdk-17-jre-headless` to "Oracle Java SE", but the container image `eclipse-temurin` was missed every time.
- Matching also uses the lists that Debian, Alpine and GitHub publish of which packages a vulnerability is in, which catch things that a name cannot, such as a library hidden inside another package, but they can take days to appear.
- Claude's names feed the code matching in [0010](0010-match-every-cve-first-and-ignore-ratings.md): code still matches every CVE and Claude only supplies the names it matches by.
