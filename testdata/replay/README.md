# Replay cases
Past vulnerabilities as they unfolded, to score `smm`'s verdicts. Each folder is one: what was public and when, made-up systems and the right verdict for each.

| Case | Systems | Hard part |
| --- | --- | --- |
| [PHP2Shell](php2shell/case.yaml) | 7 | the CVE record doesn't mention PHP 7.3, which needed the fix too |
| [Java4Shell](java4shell/case.yaml) | 8 | the CVE record doesn't mention the CPU, which decides it |
| [OpenSSL](openssl/case.yaml) | 6 | the same code under other names, next to different software that does the same job |
| [Dirty Wrap](dirty-wrap/case.yaml) | 7 | the CVE record says older kernels are safe. Red Hat's older kernel isn't |

## Rules
- **nothing from the future**: a document counts from the earliest time its text can be shown to have been public. With only a date, that's the end of the day
- **a wrong "not affected" is never acceptable**, so `accept` can't include it
- **"not affected" rests on** a vendor's or distribution's document and a fact about the system
- systems are made up. Documents are real: CVE records are complete, the rest are excerpts or short summaries with a link
- exploits are only dated, never linked or copied

The loader in `internal/replay` refuses a case that breaks these. `task replay` scores the assessor on them.

## Where the dates come from
| Document | Dated by |
| --- | --- |
| CVE record | the history of [cvelistV5](https://github.com/CVEProject/cvelistV5) |
| Debian advisory | [its list](https://salsa.debian.org/security-tracker-team/security-tracker/-/tree/master/data) |
| Red Hat, Ubuntu | the last change in their own data, as earlier wording isn't kept |
| package changelog | its own entry |
