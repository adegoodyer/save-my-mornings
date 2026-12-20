GHSA-jh7r-pf92-7jp8
Title: Compress middleware: unbounded Accept-Encoding parsing allows unauthenticated memory exhaustion
## Summary

There is a high-severity vulnerability in Traefik's Compress middleware. For each request, the middleware allocates one entry for each comma-separated token of every `Accept-Encoding` header and sorts them all, with no limit on the number of tokens, although only the preferred encoding is used. An unauthenticated HTTP/2 client can use HPACK indexing to send, within the default entryPoint limits, headers that decode to about 1 MiB per stream but make the middleware allocate about twenty times more; a few megabytes of upload exhaust the memory of the Traefik process and crash it. Any router that uses the Compress middleware is affected, and HTTP/2 is enabled by default on every entryPoint.

The patched versions keep at most one entry per supported encoding, whatever the number of tokens, and only accept the quality values defined by RFC 9110; see the v3.7.23 migration guide. Traefik v2 is not affected: it does not parse the `Accept-Encoding` header itself. Traefik v3.0.2 to v3.6 are affected and will not receive a patch: upgrade to a patched version of a maintained line.

## Patches

- https://github.com/traefik/traefik/releases/tag/v3.7.23
- https://github.com/traefik/traefik/releases/tag/v3.8.3

## For more information

If you have any questions or comments about this advisory, please [open an issue](https://github.com/traefik/traefik/issues).

Affected, in the project's own words: github.com/traefik/traefik/v3 >= v3.0.2, <= v3.7.22. Fixed in v3.7.23
Affected, in the project's own words: github.com/traefik/traefik/v3 >= v3.8.0-rc.1, <= v3.8.2. Fixed in v3.8.3
