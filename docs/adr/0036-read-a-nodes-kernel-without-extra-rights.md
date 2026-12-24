# 0036 - Read a node's kernel without extra rights and through the cluster's collector

- Status: accepted (2026-12-24)

## Context

A Kubernetes cluster is made of machines called nodes, whose kernel every container on them shares. Kubernetes tells which version of the kernel a node runs but not which of its modules are loaded or could be. Modules are the parts of the kernel that can be added while it runs. Most kernel vulnerabilities are in one of them, so without that list most can't be ruled out.

The collector for a whole machine reads all of this, but it mounts the machine's entire disk. That's too much to ask for on every node of a cluster. An ordinary container without extra rights was measured on a Linux machine. It saw the loaded modules and the processor's features, but none of the 1,310 modules that the kernel had built in or could load. With the folder `/lib/modules` mounted read-only it saw the same as the machine itself.

Nodes also come and go by themselves, so nobody can hand each one a key.

## Decision

- **One small pod on each node.** `smm collector node` runs as an ordinary user with no added rights and reads the kernel's version, its modules and the processor's features. The rest of what it could read is the container's own and not the node's, so it's left out.
- **One folder of the node, read-only.** The pod mounts `/lib/modules`. The mount can be left out, which leaves out the modules that aren't loaded.
- **It tells the cluster's collector and not the server.** With `--nodes`, the cluster's collector listens for them and adds what they say to its own report. The nodes need no key and no way out of the cluster.
- **Kubernetes says which node it is.** The pod sends a token that Kubernetes made for it, for the audience `smm-collector`. The cluster's collector asks Kubernetes whose token it is and which node that pod runs on. It needs the right to create a `TokenReview`, which is how that question is asked.
- **Nodes with the same software are one system.** Where they differ, the one that's easiest to attack counts: a module is loaded if any node has it loaded and refused only if they all refuse it. The system's name has no node's name in it, so replacing nodes doesn't make every problem new again.
- **Nodes that say nothing are named.** Their kernel's version is still checked. When only some of a kind have reported, every fact about a module says that it isn't about all of them.

## Considered

- Mounting nothing - not chosen because most kernel vulnerabilities would stay inconclusive.
- Mounting the node's whole disk - not chosen because it shows every file that the pod's user may read, for the sake of the node's own packages.
- A key for each node - not chosen because a cloud adds and removes nodes without anyone there to hand one out.
- One shared password for all nodes - not chosen because any node could then pose as another.
- One system for each node - not chosen because every kernel vulnerability would be listed once per node.

## Consequences

- The packages of the node's own system aren't read, which the report says. Someone who looks after the nodes' system themselves can install the machine collector there as well.
- Kubernetes' two stricter pod security levels, baseline and restricted, forbid mounting a folder of the node. The same goes for OpenShift and GKE Autopilot unless an exception is made. There, either the namespace gets an exception or the mount is left out.
- Some nodes can't run such a pod, such as AWS Fargate's. They're reported as not read. Windows nodes aren't read either.
- A pod that runs in a small virtual machine of its own sees that machine's kernel. A reading for another kernel than the one Kubernetes names isn't used.
- What stops a module from being loaded in the node's own settings, in `modprobe.d`, isn't seen. Such a module counts as one that could be loaded.
- The token travels unencrypted inside the cluster. Whoever reads it could give false facts about that one node until it expires, but can't use it for the Kubernetes API.
- After a restart, the cluster's collector waits up to 90 seconds for the nodes before it reports.
