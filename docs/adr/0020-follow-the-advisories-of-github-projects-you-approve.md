# 0020 - Follow the advisories of GitHub projects, each one approved by you

- Status: accepted (2026-12-20)
- Recorded: 2026-12-23, from the design, the measurements, the requirements and git history (commit `7fcd14a`)

## Context

A security advisory is a notice in which a project says what is wrong with its software, which versions are affected and how to fix it. Many projects publish theirs on GitHub, where each has an identifier starting with `GHSA` (GitHub Security Advisory). A CVE number is separate and publishing an advisory does not add one. On 2026-12-20 the pages of about 50 projects that one real Kubernetes cluster runs were read: 487 advisories were published in the year and 255 had no CVE number. GitHub's own list of reviewed advisories had only 6 of those 255, so a tool that read the CVE list and that list would still miss the other 249. Some were serious: Argo CD published two advisories rated critical without CVE numbers five days earlier.

## Decision

`smm sources` lets you follow a project's advisories directly. `smm sources suggest` finds the projects worth following:

1. It reads your systems. Programs written in Go usually contain the address of their own GitHub project.
2. For other public images and programs, Claude searches the web for the project behind each one. Names of images from a private registry are never sent.
3. Ordinary code reads the advisories of every project found, which drops a project that does not exist.
4. It asks whether you want to follow each project that has published at least one advisory without a CVE number in the last year and "never" is remembered.

You approve each project because following one tells GitHub something about what you run. A project's advisories can only be requested by its name, whereas `smm` otherwise asks about a CVE number or downloads a whole list. `smm sources suggest` itself makes the same kind of request for every project it finds before it asks you about any of them. If you do not want that you can add the projects you need with `smm sources add` instead. `smm` also reads GitHub's central list of reviewed advisories, which covers the libraries programs are built from without any choice from you. Only projects on GitHub can be followed.

An advisory is matched and assessed like a CVE, with these differences: the newest 100 advisories of a followed project are read whatever their age, a project's images count as one piece of software (Harbor, for example), code reused in another program does not alert by itself ([0018](0018-a-missing-part-lowers-urgency-and-never-the-verdict.md)), the exploit lists and distribution records cannot help so `smm` relies on what the project says and on web searches and a CVE number given later takes over from the advisory.

## Considered

- Reading only the CVE list - not chosen because about half of the advisories in the measured year never got a CVE number.
- Reading the CVE list and GitHub's reviewed advisories - not chosen as enough, because it still misses 249 of 255.
- Following every project found without asking - not chosen because following a project tells GitHub something about what you run.

## Consequences

- For the measured cluster and two other machines, `smm sources suggest` took 27 seconds and suggested 17 projects.
- Advisories published on a company's own website are not covered unless they also get a CVE number.
- GitHub's central list had 111 advisories without a CVE number among the 660 it published in a month, mostly about libraries.
