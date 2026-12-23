# 0028 - Read a machine's containers through Docker's socket, only when asked

- Status: accepted (2026-12-23)

## Context

A collector is `smm` running on a machine, reporting what that machine runs to the server. Many machines also run containers with Docker, a tool that runs applications in containers, each with its own software inside. A collector that only reads the machine's own packages misses everything in those containers. Until now it said so as a gap.

The software inside a container is in its image. Syft, the tool `smm check` already uses to list what's in an image, can read an image that's on the machine through Docker. To know which containers are running, which images they use and which ports they're given on the machine, something has to ask Docker, which listens on a socket, usually `/var/run/docker.sock`.

Anyone who can use that socket can start a container with the machine's whole filesystem mounted, so access to it is as good as being an administrator. A collector otherwise runs as its own user with no special rights.

## Decision

`smm collector run --docker` or `SMM_COLLECTOR_DOCKER=true` makes the collector list the running containers through Docker's socket and scan each image once with Syft, using `docker:<image ID>` so that the image already on the machine is read and nothing is pulled. It's off unless you turn it on. Turning it on means adding the collector's user to the `docker` group. The collector sends a short list of each container's packages with its report. The server checks each container as a system of its own, named like a cluster's containers, such as `civo-monitor: kuma`. Its published ports are recorded as who can reach it.

## Considered

- Reading each container's operating system package files without Syft - not chosen because it misses every library inside an image, such as npm and Python packages, which is where many vulnerabilities are.
- Turning it on by default - not chosen because it would quietly give every collector an administrator's power over its machine.
- A proxy in front of Docker's socket that only allows reading - not built in, because it's more to set up and run. The docs describe it for anyone who wants it.

## Consequences

- With `--docker`, a machine's containers are covered and the gap about running containers goes away. Without it, the gap stays.
- The collector's user can control the machine through Docker. The docs say so where you turn it on.
- Syft has to be installed on the machine. Without it, the collector says the containers couldn't be read. The collector's own container image includes it.
- A container's settings can't be read with the fixed checks, which only run on the machine, so a verdict that needs one stays inconclusive.
