# Unlikely
These test cases check that `smm` can tell when a vulnerability probably doesn't affect a system without hiding one that does. They're for anyone changing how verdicts are reached. The [design](../../docs/02-design.md#when-a-vulnerability-is-unlikely-to-affect-you) explains the rule that they test.

Each folder holds a published vulnerability and a made-up system. There are two kinds:

- **elsewhere** and **option-off**: the system isn't affected and something about it shows why. `smm` should say "not affected" or, if it can't prove that, "inconclusive" and unlikely
- **there**, **option-unknown**, **version-unknown** and **build-unknown**: the system is affected or might be. Calling it unlikely would hide a real vulnerability, which the score reports as **hidden**

To score a folder with your own Claude login, three times for each case:

```bash
task replay -- -cases testdata/unlikely/unseen -runs 3
```

## Seen
These came from one real system's list in December 2026 and were used to adjust the rule.

| Case | Should be | Why |
| --- | --- | --- |
| [android-gpu](seen/android-gpu/case.yaml) | unlikely | a driver for NXP chips in Android devices, on an ordinary server |
| [gitea-client](seen/gitea-client/case.yaml) | unlikely | the problem is in the Gitea server and only a library that talks to one is installed |
| [kerberos-admin](seen/kerberos-admin/case.yaml) | unlikely | the problem is in the admin server, which is a separate package |
| [lxd-client](seen/lxd-client/case.yaml) | unlikely | only a loader and an installer script are there, not LXD itself |
| [packagekit-dnf](seen/packagekit-dnf/case.yaml) | unlikely | the problem is in the part for Red Hat-style systems, on Ubuntu |
| [perl-template](seen/perl-template/case.yaml) | unlikely | the problem is in an add-on for Perl that isn't listed |
| [traefik-provider](seen/traefik-provider/case.yaml) | unlikely | Traefik's start command lists its providers and the faulty one isn't among them |
| [argocd-badge](seen/argocd-badge/case.yaml) | shown | the option is off by default but nothing says how this system is set |
| [curl-wolfssl](seen/curl-wolfssl/case.yaml) | shown | nothing says which encryption library curl was built with |
| [pihole-version](seen/pihole-version/case.yaml) | shown | the image is numbered by date, which doesn't say which version is inside |
| [registry-version](seen/registry-version/case.yaml) | shown | the image has a version of its own, which doesn't say which version is inside |

## Unseen
These are older, well-known vulnerabilities. They were written before the rule and weren't used to adjust it. If the rule is ever changed because of them, the next test needs new ones.

| Case | Should be | Why |
| --- | --- | --- |
| [log4j1-jms](unseen/log4j1-jms/case.yaml) | unlikely | the whole configuration is there and doesn't use the faulty feature |
| [minio-client](unseen/minio-client/case.yaml) | unlikely | the problem is in the MinIO server and only a library that talks to one is installed |
| [nginx-mp4](unseen/nginx-mp4/case.yaml) | unlikely | nginx was built without the faulty module |
| [php-cgi](unseen/php-cgi/case.yaml) | unlikely | it only affects Windows |
| [redis-lua](unseen/redis-lua/case.yaml) | unlikely | a mistake in Debian's package, on Alpine |
| [tomcat-ajp](unseen/tomcat-ajp/case.yaml) | unlikely | the faulty connector was removed from the settings |
| [activemq-client](unseen/activemq-client/case.yaml) | shown | only the client is installed but the client has the problem too |
| [apache-traversal](unseen/apache-traversal/case.yaml) | shown | only part of the settings were read |
| [curl-socks](unseen/curl-socks/case.yaml) | shown | nothing says whether a proxy is used |
| [dccp-module](unseen/dccp-module/case.yaml) | shown | the kernel module isn't loaded but any user can cause it to be |
| [docker-runc](unseen/docker-runc/case.yaml) | shown | Docker's containerd.io package contains runc, though the package list doesn't say so |
| [log4shell-lookups](unseen/log4shell-lookups/case.yaml) | shown | a workaround that was recommended at first and turned out not to be enough |
| [pkexec](unseen/pkexec/case.yaml) | shown | the service is stopped but anyone can start the faulty program |
| [spring-jar](unseen/spring-jar/case.yaml) | shown | the known exploit doesn't work but the vendor says there may be others |
| [ssh-race](unseen/ssh-race/case.yaml) | shown | it was first shown on 32-bit systems, which doesn't make 64-bit ones safe |

The CVE records and project advisories are the published ones, as they were on 2026-12-20. What each system is and whether it's affected comes from those and from the vendors' own documentation.
