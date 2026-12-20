GHSA-h7j7-gm2j-mq6j
Title: Kubernetes Ingress NGINX provider: forged X-Original-URL header bypasses auth-url external authentication
## Summary

There is a high-severity vulnerability in Traefik's Kubernetes Ingress NGINX provider. When an Ingress uses the `nginx.ingress.kubernetes.io/auth-url` annotation, or the provider sets `globalAuthURL`, Traefik forwards the client's own `X-Original-URL`, `X-Original-URI`, `X-Original-Method`, `X-Auth-Request-Redirect`, `X-Real-IP` and `X-Sent-From` headers to the external authentication service, where ingress-nginx sets them from the request. An authentication service that authorizes on these headers, for example Authelia, decides on a URL chosen by the client: an unauthenticated client that sends a forged `X-Original-URL` pointing at a URL the policy allows reaches the protected backend, and a logged-in user reaches applications restricted to other groups.

The patched versions set these headers from the request, as ingress-nginx does, and discard the values sent by the client; see the v3.7.23 migration guide, because a load balancer `X-Real-IP` value is no longer forwarded. Traefik v2 is not affected: the Kubernetes Ingress NGINX provider was introduced in v3.5. Traefik v3.5 and v3.6 are affected and will not receive a patch: upgrade to a patched version of a maintained line.

## Patches

- https://github.com/traefik/traefik/releases/tag/v3.7.23
- https://github.com/traefik/traefik/releases/tag/v3.8.3

## For more information

If you have any questions or comments about this advisory, please [open an issue](https://github.com/traefik/traefik/issues).

Affected, in the project's own words: github.com/traefik/traefik/v3 >= v3.5.0-rc1, <= v3.7.22. Fixed in v3.7.23
Affected, in the project's own words: github.com/traefik/traefik/v3 >= v3.8.0-rc.1, <= v3.8.2. Fixed in v3.8.3
