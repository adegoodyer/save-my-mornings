# 0035 - Scan every image a cluster runs, in a container beside the collector

- Status: accepted (2026-12-24)

## Context

A collector is `smm` running beside a system, reporting to the server what's there. The one for a Kubernetes cluster knows which images run, but a vulnerability is usually in one of the packages inside them. Some clusters run Trivy Operator, a scanner that keeps a package list for each container. `smm check` uses those lists. Many clusters don't have it, so relying on it would leave every container there reported as not checked.

Reading an image is heavy work. Syft, the scanner that `smm` uses for images elsewhere, needed 207 MB of memory for a small image and 460 MB for one of about 1 GB. An idle collector may use 50 MB. Trivy Operator's lists are large too: on a cluster with 350 running containers there were 872 lists of 223 MB in total, although one for each running image came to 18 MB.

## Decision

Every image that runs is read, whatever else the cluster has.

- **A scanner of its own.** `smm collector scanner` runs as a second container in the collector's pod. It fetches one image at a time from its registry and reads it with Syft. It has its own memory limit, so an image that's too large stops the scanner and not the collector. It only listens on the pod's own address, because whoever can reach it can use its registry logins. Without `--scanner` it isn't used.
- **Trivy Operator's lists first.** If the cluster has them, the collector asks for their names only, then reads one list for each running image. A list has to name the same image and tag as the container. Those for `latest` are passed over when there's a scanner, because that name may have meant another image by then.
- **What's running, not what the tag says now.** The scanner asks the registry for the digest that the node pulled, a fingerprint of the exact image. It also names the processor architecture of the node.
- **Each image once.** An image with the same digest never changes, so its list is kept in a file and never made again. The report has each image's packages once and every container points to its image. The report is compressed.
- **Reporting doesn't wait.** What's known is reported straight away, with the other images marked as waiting to be scanned. The rest follow when the scans are done.
- **Registry logins come from you.** The scanner reads a standard Docker config file that you mount. The collector still never asks Kubernetes for Secrets.

## Considered

- Only using Trivy Operator's lists - not chosen because many clusters would need to install it first.
- Always scanning, even when there are lists - not chosen because it repeats work that the cluster has already done.
- Scanning inside the collector - not chosen because the collector would need the scanner's memory all the time and would stop with it.
- A Kubernetes Job for each image - not chosen because the collector would need permission to create pods, which is close to being an administrator.
- Reading images from each node's own store - not chosen because it needs access to the container engine, which is as good as being an administrator of the node.
- Letting the collector use the cluster's own registry logins - not chosen because they're Secrets.

## Consequences

- A plain cluster is covered with nothing else installed. CI checks that on a temporary one.
- The first scan of a large cluster takes a while, as each image takes from seconds to minutes. A failed image is tried again after an hour.
- If the collector's files don't outlive its pod, everything is scanned again after a restart. A volume avoids that, which matters for registries that limit downloads, such as Docker Hub.
- An image that only exists on a node can't be read. The same goes for one that nodes fetch through a mirror when the scanner can't reach the original registry. Both are reported as not checked.
- Private images in registries whose logins expire within hours, such as Amazon ECR, are reported as not checked. A later roadmap step adds the identity that cloud clusters give their pods.
- Trivy Operator's lists name a tag and rarely a digest. If a version's tag is moved to another image, its list can be about the older one, the same as with `smm check`.
- The server takes a report of up to 64 MB once unpacked, which is several hundred images or more. A larger cluster's report would be refused.
