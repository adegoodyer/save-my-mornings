GHSA-88wr-8qw5-5gwv
Title: Stored XSS via unescaped Application status in the status badge
### Impact

When the status badge is enabled, the badge endpoint (`/api/badge`) inserts an Application's health status, sync status and last synced revision into the badge SVG without escaping them. A user who can create Applications can set these status fields to markup when creating an Application, and the badge then serves that markup, including a script, as an SVG document on the Argo CD origin.

The badge endpoint does not require authentication. Anyone who opens the badge URL directly in a browser (for example by following a link) runs the attacker's script on the Argo CD origin. If that person is logged in to Argo CD, the script can call the Argo CD API with their session and do anything they are allowed to do, for example as an administrator. A badge embedded as an image (such as in a README) does not run the script; the victim has to open the badge URL itself.

All versions from v1.2.0 onward are affected; v1.1.2 and earlier are not. The health and sync status text were first inserted unescaped in [c26c07d](https://github.com/argoproj/argo-cd/commit/c26c07d938a044a505b71ff1b1d23d52449dfd61) (#1844), and the revision text, which the controller does not overwrite, was added in v1.5.0.

Only installations with `statusbadge.enabled: "true"` in `argocd-cm` are affected. The setting is off by default. The attacker needs permission to create an Application (`applications, create`) in some project. The planted value can persist indefinitely: the revision text is kept after the controller reconciles the Application, and the attacker can stop reconciliation of their own Application.

### Patches

A patch for this vulnerability has been released in the following Argo CD versions:

* v3.6.7
* v3.5.13
* v3.4.19

The fix escapes every value inserted into the badge SVG (health status, sync status, revision and application name), so they are always rendered as text.

### Workarounds

Disable the status badge by removing `statusbadge.enabled` from `argocd-cm` or setting it to `"false"` (see [Status Badge](https://argo-cd.readthedocs.io/en/stable/user-guide/status-badge/)).

If the badge must stay enabled, block requests to `/api/badge` at the ingress or load balancer in front of the Argo CD API server.

### Credits

The Argo CD team would like to thank @tunaflabs and @Kushalkhemka for responsibly disclosing this issue.

### References

* Introducing commit: https://github.com/argoproj/argo-cd/commit/c26c07d938a044a505b71ff1b1d23d52449dfd61
* [Status Badge](https://argo-cd.readthedocs.io/en/stable/user-guide/status-badge/)

### For more information

* Open an issue in [the Argo CD issue tracker](https://github.com/argoproj/argo-cd/issues) or [discussions](https://github.com/argoproj/argo-cd/discussions)
* Join us on [Slack](https://argoproj.github.io/community/join-slack) in channel #argo-cd

Affected, in the project's own words: github.com/argoproj/argo-cd >= 1.2.0, < 2.0.0
Affected, in the project's own words: github.com/argoproj/argo-cd/v2 >= 2.0.0
Affected, in the project's own words: github.com/argoproj/argo-cd/v3 >= 3.0.0, < 3.4.19 || >= 3.5.0, < 3.5.13 || >= 3.6.0, < 3.6.7. Fixed in 3.4.19, 3.5.13, 3.6.7
