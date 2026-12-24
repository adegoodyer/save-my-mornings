# 0033 - A cluster's collector asks the Kubernetes API itself and sends only facts

- Status: accepted (2026-12-24)

## Context

A collector is `smm` running beside a system, reporting to the server what's there. For a Kubernetes cluster, which runs applications in containers across several machines, `smm check` already works out what runs, how it can be reached and a few settings. It does that from your own machine with your own login, through Kubernetes' command-line tool `kubectl`. A collector inside the cluster has neither. It should also be small, need as little access as possible and suit any cluster.

On a real cluster with 401 pods, `kubectl` needed 128 MB of memory just to list the pods. An idle collector may use 50 MB.

## Decision

`smm collector run --cluster` or `SMM_COLLECTOR_CLUSTER=true` reports the cluster it runs in instead of a machine.

- **Reading.** It asks the Kubernetes API directly over HTTPS with its pod's own identity, 100 objects at a time. The code that works out the facts is the same as for `smm check`, so both reach the same result.
- **What it sends.** It sends only the facts that were worked out: each container's image, how it can be reached and its known settings. Raw objects never leave, because they can hold passwords in environment variables.
- **What it may read.** Pods, Services, nodes, routes and network policies, plus the few ConfigMaps from [0021](0021-read-a-few-settings-from-clusters.md) by name. A ConfigMap is where Kubernetes keeps ordinary settings. It never asks for Secrets and doesn't run commands in containers.
- **When.** It looks every 15 minutes, reports when something has changed and at least once a day, like a machine's collector.
- **Joining.** You join from your own machine and give the collector its key file in a Secret. It then needs no storage and no permission to change anything.
- **What's public.** It looks up the names of routes with the cluster's DNS. A public address shows that a route is public, but a private one proves nothing, because some networks give private addresses inside for sites that are public. `--dns` or `SMM_COLLECTOR_DNS` names a DNS server outside the cluster that settles it.

## Considered

- Putting `kubectl` in the collector's image - not chosen because of the memory it needs. It's also one more program to keep up to date.
- Kubernetes' own Go library - not chosen because it's large and only a few lists are needed.
- Reading every ConfigMap - not chosen because people sometimes keep private values in them.
- Watching the cluster all the time - not chosen because it takes more memory. The server only checks once an hour, so there's little to gain.
- Joining by itself and saving the key in the cluster - not chosen because the collector would need permission to write Secrets.
- Always asking a public DNS server - not chosen because it would be sent the names of internal sites.

## Consequences

- On the same cluster the collector used 27 MB at its peak and 18 MB when idle. It found the same 253 systems with the same settings as `kubectl` did.
- Without `--dns`, more routes are described as "whether that's from the internet isn't known" than with `smm check` on a machine outside the cluster.
- A setting in a ConfigMap that the collector may not read is reported as a gap, such as CoreDNS's when its ConfigMap has an unusual name. Adding the name to the collector's permissions closes it.
- A verdict that needs any other setting stays inconclusive. `smm explain` on a machine with access can look further.
- The packages inside containers aren't read yet, so each container is reported as not checked for them. That's roadmap step 3.2.
- If the pods can't be read, nothing is sent. An empty report is refused by the server as well, because everything that was open in the cluster would be closed as gone.
