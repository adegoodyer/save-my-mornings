# 0037 - Install the collectors with a chart of their own

- Status: accepted (2026-12-24)

## Context

A Kubernetes cluster is covered by three parts: a collector that asks Kubernetes what's running, a scanner for the images and a small pod on each node, one of the machines that the cluster is made of. They're installed with Helm, which installs software on Kubernetes from a package called a chart. The server, which gives the verdicts, already has a chart. One server can cover many clusters and doesn't have to be in any of them.

A collector needs a key, which it gets by joining the server with a code that works once. It also refused to talk to a server over plain `http`, other than one on the same machine. A server in the same cluster therefore needed an Ingress and a certificate, even though nothing leaves the cluster.

## Decision

- **A second chart**, `smm-collector`, with nothing of the server in it.
- **You join from your own machine** and put the file that this writes in a Secret. The chart takes the Secret's name and stops with instructions if there isn't one.
- **Plain `http` is allowed to a service of the same cluster**, whose name ends in `.svc` or `.svc.cluster.local`. No public name can end in those. Everything else still needs `https`.
- **The pods on the nodes run everywhere by default**, the control plane's nodes included, with the node's `/lib/modules` mounted. One setting leaves the mount out and another leaves the pods out.
- **Package lists are kept in temporary storage by default.** A volume is an option.
- **Only the pods on the nodes can reach the collector**, through a NetworkPolicy. What the pods connect to isn't limited.

## Considered

- Adding the parts to the server's chart - not chosen because every covered cluster would then carry the server's settings, with the server turned off in most of them.
- Giving the chart the invite code - not chosen because the code works once and only for an hour, while values usually end up in Git and are applied again and again. The collector would also need permission to write its key to a Secret.
- Always requiring `https` - not chosen because a cluster without an Ingress controller couldn't have both the server and a collector.
- Leaving the mount out by default, so that the chart installs under the strictest rules - not chosen because most kernel vulnerabilities would stay inconclusive without anyone noticing why.
- Always asking for a volume - not chosen because the pod would never start on a cluster without storage.
- Limiting outgoing connections - not chosen because the chart can't know which registries the images come from.

## Consequences

- Someone who can read the traffic between pods can copy the collector's key when the server is reached over `http`. With it they can send false reports for that one cluster until the collector is removed. The guide says to use `https` where there is any.
- In a namespace with stricter rules the pods on the nodes don't start until it's given an exception or the mount is left out. The other parts still work and the report says which nodes it has heard nothing from.
- Without a volume, a restart scans every image again.
- A NetworkPolicy does nothing on a cluster whose network doesn't support them. The collector still checks each token.
- The permissions are written out in the chart. A test compares them with what the code asks for, because a missing one would only show as a gap.
