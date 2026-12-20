GHSA-fjhc-m6c2-3224
Title: Extension proxy forwards client-supplied user group and target cluster headers to backends
### Impact

When Argo CD forwards a request to a proxy extension backend, it sets headers that tell the backend who the user is and which cluster the Application targets: `Argocd-User-Groups`, `Argocd-Username`, `Argocd-User-Id`, `Argocd-Target-Cluster-Name` and `Argocd-Target-Cluster-URL`. Argo CD set each of these only when it had a value of its own, and did not remove a value sent by the client. When Argo CD had no value, the client's value reached the backend unchanged.

This lets a user forge their group membership whenever their session has no groups, which is always the case for local accounts (including `admin`) and also for SSO users whose token has no groups claim. A backend that makes access decisions from `Argocd-User-Groups` then treats the user as a member of any group they name. For example, with the argocd-ephemeral-access extension a user can request and be granted any role bound to a group they are not in, which adds them to an AppProject role with that role's permissions, such as syncing Applications or running resource actions. An Application normally sets only one of destination name or server, so the user can also supply the other target cluster header. A backend that connects to the cluster named in `Argocd-Target-Cluster-URL` can be pointed at an attacker-controlled URL. When anonymous access is enabled, `Argocd-Username` and `Argocd-User-Id` can be forged in the same way.

The forged group header affects v2.13.0 onward, introduced by [878494f](https://github.com/argoproj/argo-cd/commit/878494f03778cfbdcd3b32dd5f03c37d930f2158) (#19855). Forged target cluster headers affect v2.9.0 onward, introduced by [3f9133e](https://github.com/argoproj/argo-cd/commit/3f9133eb59da818b7b24cadc871a14df7974736b) (#14800). v2.8.21 and earlier are not affected.

Proxy extensions must be enabled, which is not the default. The attacker needs a valid session with `applications, get` on an Application and `extensions, invoke` on the extension. The effect depends on how the extension backend uses these headers. argocd-server logs record Argo CD's own group values, not the header forwarded to the backend, so a forged `Argocd-User-Groups` value does not appear in its logs.

### Patches

A patch for this vulnerability has been released in the following Argo CD versions:

* v3.6.7
* v3.5.13
* v3.4.19

Argo CD now removes any client-supplied `Argocd-User-Groups`, `Argocd-Username`, `Argocd-User-Id`, `Argocd-Target-Cluster-Name` and `Argocd-Target-Cluster-URL` headers before setting its own values, so a header Argo CD has no value for is not sent to the backend. It also forwards only the first `Argocd-Application-Name` and `Argocd-Project-Name` value, the one Argo CD authorized, and drops any repeated values the client sent.

### Workarounds

If proxy extensions are not needed, disable them by removing `server.enable.proxy.extension` from `argocd-cmd-params-cm` or setting it to `"false"`, then restart the API server. See [Proxy Extensions configuration](https://argo-cd.readthedocs.io/en/stable/developer-guide/extensions/proxy-extensions/#configuration).

Otherwise, grant `extensions, invoke` only to SSO groups, not to individual accounts, the default role (`policy.default`) or anonymous access, so that every user who can call an extension has at least one group and the forged `Argocd-User-Groups` header is overwritten. See [the `extensions` resource](https://argo-cd.readthedocs.io/en/stable/operator-manual/rbac/#the-extensions-resource) and [Using SSO Users/Groups](https://argo-cd.readthedocs.io/en/stable/operator-manual/rbac/#using-sso-usersgroups). This does not stop forged target cluster headers.

### Credits

The Argo CD team would like to thank @akshatgit, @5ud0er, @zenniskayy2k4, @HamdaanAliQuatil, @0xshylines, @shakreiner, @HAN-BAMBO, @MutedCybersecurity, @SounLabs, @0xRrudy, @dukesp69, @codemath3000, @k-luecke, @OssamaStar53, and @maheshkukreja for responsibly disclosing this issue.

### References

* [Commit introducing the user groups header (#19855)](https://github.com/argoproj/argo-cd/commit/878494f03778cfbdcd3b32dd5f03c37d930f2158)
* [Commit introducing the target cluster headers (#14800)](https://github.com/argoproj/argo-cd/commit/3f9133eb59da818b7b24cadc871a14df7974736b)
* [Proxy Extensions](https://argo-cd.readthedocs.io/en/stable/developer-guide/extensions/proxy-extensions/)

### For more information

* Open an issue in [the Argo CD issue tracker](https://github.com/argoproj/argo-cd/issues) or [discussions](https://github.com/argoproj/argo-cd/discussions)
* Join us on [Slack](https://argoproj.github.io/community/join-slack) in channel #argo-cd
Affected, in the project's own words: github.com/argoproj/argo-cd/v2 >= 2.9.0
Affected, in the project's own words: github.com/argoproj/argo-cd/v3 >= 3.0.0, < 3.4.19 || >= 3.5.0, < 3.5.13 || >= 3.6.0, < 3.6.7. Fixed in 3.4.19, 3.5.13, 3.6.7
