# 0021 - Read a few named settings of well-known programs in a cluster

- Status: accepted (2026-12-20)
- Recorded: 2026-12-23, from the design, the measurements, the roadmap and git history (commit `62d04f1`)

## Context

Many vulnerabilities only matter when an optional feature is switched on. If `smm` cannot see whether it is, the best it can say is inconclusive, even when the feature is off. A ConfigMap is where Kubernetes keeps ordinary settings as opposed to a Secret, which is for passwords and people do sometimes put private values in a ConfigMap.

## Decision

For four programs that are common in clusters and keep their settings in a known place, `smm` reads the settings that vulnerabilities most often depend on:

| Program | Where `smm` looks | What it reads |
| --- | --- | --- |
| Argo CD | the `argocd-cm` and `argocd-cmd-params-cm` ConfigMaps | optional features, such as the status badge, proxy extensions and the options given to Kustomize |
| Cilium | the `cilium-config` ConfigMap | which features are on, such as encryption, ingress and network policies |
| CoreDNS | its Corefile | which plugins it uses and which protocols it answers on |
| Traefik | its start options | whether those are its whole configuration and the kinds of middleware in the cluster |

Only settings on a [fixed list](../../internal/collect/settings.go) are passed on and for some of them, such as login providers, `smm` says only that they are set and never what to. Two rules stop this from hiding a real vulnerability: a setting that is not on the list is unknown and the evidence says so and a verdict lasts only as long as the settings it was based on, so if one changes the next check looks at that vulnerability again.

## Considered

- Staying with inconclusive when the settings cannot be seen - not chosen because features that are off would keep being reported as unknown.
- Passing on whole ConfigMaps - not chosen because people sometimes put private values in them, so only the fixed list is sent.

## Consequences

- On the real cluster this cleared three of the four open Argo CD vulnerabilities, because the features they need are turned off. The fourth does not depend on a setting and is still reported.
- The first score on 12 [test systems](../../testdata/settings/README.md) found a real weakness: in 1 of 18 attempts on the systems that are affected, Claude took a setting that the evidence did not mention to be off. The evidence now says that nothing is known about settings it does not name and none were hidden in 32 further attempts.
- Adding a program means adding its settings to the fixed list in code.
