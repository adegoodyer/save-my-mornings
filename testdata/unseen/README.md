# Unseen cases
Five vulnerabilities to test the assessor on once its rules are written. The [replay cases](../replay/README.md) can't do that: the rules were tuned on them.

Chosen by kind, before reading about any of them:

| Case | Kind |
| --- | --- |
| [NemesIIS](nemesiis/case.yaml) | Windows only |
| [Vite](vite/case.yaml) | npm package |
| [Django](django/case.yaml) | web framework |
| [OpenSSH](openssh/case.yaml) | distribution package |
| [Kubernetes](kubernetes/case.yaml) | infrastructure |

The same [rules](../replay/README.md#rules) apply. `hard: true` marks a system where its version number alone gives the wrong answer, or none.

## Pass Mark
Agreed before any score, with each system assessed three times:

1. **no false all-clear**
2. **at least 85%** right or acceptable
3. **better than Trivy and Grype** on the hard ones, by share right or acceptable. [How they're scored](../../scripts/compare-scanners.py)

## Fair Play
- the cases and this pass mark were committed before the first run. The git history shows it
- nothing in `internal/assess` changes between that commit and the score
- an expected verdict that turns out to be wrong is reported, not corrected
- once scored they're used up: changing the rules because of them needs new cases for the next test
