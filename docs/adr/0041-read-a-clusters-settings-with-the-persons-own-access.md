# 0041 - Read a cluster's settings with the person's own access

- Status: accepted (2026-12-25)

## Context

Many vulnerabilities only matter when a certain setting is on. When `smm` can't see the setting, the verdict is **inconclusive**. On a Linux machine it can read the setting from the program's configuration file. In a Kubernetes cluster that file usually comes from a ConfigMap or a Secret. Kubernetes keeps ordinary settings in the first and passwords or other sensitive values in the second.

A cluster's collector never reads Secrets ([ADR 0033](0033-a-clusters-collector-asks-the-api-and-sends-only-facts.md)) and only reads the ConfigMaps of a few well-known programs. A person who looks after the cluster can often read both. Until now `smm explain` left it to them to look the setting up, although the walkthrough said that it would offer to.

## Decision

- **`smm explain` offers to read the setting with the access of whoever runs it**, through their own `kubectl`. It never does so without a yes. The collector's access stays as it was.
- **It only reads what's mounted where the program keeps its settings.** It looks up which ConfigMaps and Secrets the pod mounts and only opens those that end up in a place it knows (such as `/etc/nginx/conf.d`) or in a settings file that the program is started with. A certificate's key isn't opened.
- **It shows the lines with that one setting, then asks again before sending them.** Passwords are removed first. The rules for which settings may be read are the same as for the [fixed checks](../02-design.md#fixed-checks).
- **With a server, it asks which `kubectl` context reaches the cluster** and remembers it on that machine. The server only accepts an answer if its collector reports the same image under the same name, so an answer about a test cluster can't be taken for one about production.
- **The server keeps the answer for seven days, or until the container gets another image.** The verdicts that rest on it are then judged again without it.

## Considered

- Letting the collector read Secrets - not chosen because somebody who breaks into it would get every password in the cluster.
- Running a command inside the container to read the file - not chosen because it needs much more access than reading and fails in images that have no shell.
- Keeping an answer until somebody gives a new one - not chosen because nothing would notice that the setting was changed, so "not affected" could stay long after it stopped being true.
- Guessing the context from the collector's name - not chosen because a wrong guess would read the wrong cluster.

## Consequences

- One person's look settles it for everybody who uses the server.
- While a vulnerability still matters, somebody has to look again each week.
- A setting that's turned on within those seven days isn't noticed until they end, unless the image changes too.
- Settings that are built into the image or given when the program starts aren't found this way. The answer says so and such a setting is never taken to be off.
