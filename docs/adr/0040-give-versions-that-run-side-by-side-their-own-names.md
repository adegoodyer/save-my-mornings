# 0040 - Give versions that run side by side their own names

- Status: accepted (2026-12-25)

## Context

`smm` lists the containers of a Kubernetes cluster by the name of what they belong to, such as a Deployment, so that a replaced pod is still the same system. The made-up parts of a name are left out ([ADR 0038](0038-recognise-pods-that-come-and-go.md)). Each system has one verdict for each vulnerability, stored under its name.

Two versions of the same thing can run side by side for a long time. The storage system Longhorn keeps the older version of its engine running until every volume has moved. A CI system runs the same kind of job with a different image each time. Both versions then had one name and so one place for a verdict:

- the verdict of one version replaced the other's, so "not affected" for the newer one could hide that the older one was affected
- every hourly run found other packages than the verdict was about, so it asked Claude again. On one cluster that was about 20 vulnerabilities an hour

## Decision

- **When systems share a name, all but the newest have their image's name and tag added**, such as `storage/instance-manager, container instance-manager (longhorn-instance-manager:v1.13.0)`. If the tag is the same too, part of the image's digest, its fingerprint, is added.
- **The newest keeps the plain name.** Numbers in the tag count as numbers, so 1.10 is newer than 1.9. After an upgrade, the new version is still the same system.
- **A short-lived system is remembered for two days for each image it ran**, not only for the last one. If a tag such as `latest` moves to another image, the new image replaces the old one.
- **A job's name can also end in a hash with Kubernetes' random letters straight after it**, such as `shop-discovery-7af5ad847p484`. That's left out as well, but only for jobs.

## Considered

- Treating both versions as one system with the packages of both - not chosen because they can be built on different Linux distributions, each with its own list of fixes.
- Always adding the tag to the name - not chosen because every upgrade would then be a new system.
- Reading the cluster's jobs, which say exactly which part of their name is made up - not chosen because the collector would need one more permission to save a rule that rarely matters.

## Consequences

- Each version has its own verdicts and is only asked about once.
- When a job's image is upgraded, the older version stays listed beside the new one for up to two days.
- A job that somebody named with three or more of the characters 0-9 and a-f before five that look random is listed without that ending. The container is still checked.
