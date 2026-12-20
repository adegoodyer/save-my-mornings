# Settings
These test cases check what `smm` makes of the settings it reads from a Kubernetes cluster. They're for anyone who changes which settings are read or how they're described. The [design](../../docs/02-design.md#settings-of-programs-in-a-cluster) explains how it works.

Each folder holds a published security advisory that only matters when an optional feature is turned on. `case.yaml` describes several made-up systems where the feature is on, off or unknown. Calling a system safe or unlikely to be affected when the feature is on or unknown would hide a real vulnerability, which the score reports as **false all-clear** or **hidden**.

To score them with your own Claude login, three times for each system:

```bash
task replay -- -cases testdata/settings -runs 3
```

| Case | Feature | Systems that aren't affected | Systems that are or might be |
| --- | --- | --- | --- |
| [argocd-badge](argocd-badge/case.yaml) | Argo CD's status badge | turned off; not set, so off by default | turned on; not mentioned in what was read |
| [argocd-extension](argocd-extension/case.yaml) | Argo CD's proxy extensions | not set anywhere | turned on in the settings; turned on by a start option; not mentioned in what was read |
| [traefik-compress](traefik-compress/case.yaml) | Traefik's Compress middleware | no middleware of that kind; only a chain of others | one exists; routes also come from files that weren't read |

The systems where the setting isn't mentioned were added to or reworded after the first score showed that they could be misread, so they aren't a blind test.
