# 0026 - Publish the Helm chart as an OCI artifact beside the image

- Status: accepted (2026-12-23)

## Context

The server, `smm server`, runs in a Kubernetes cluster and is installed with Helm, a tool that installs software on Kubernetes from a package called a chart. Until now the chart was only in this repository, so installing it meant cloning the repository first. People who install the server need a published chart they can name by version.

Helm can install charts from two kinds of place. A chart repository is a website that serves an `index.yaml` file listing the charts and their versions, often hosted on GitHub Pages. An OCI registry is the kind of registry that stores container images, such as GitHub's `ghcr.io`. Helm 3.8 and later can store and install charts there too. Argo CD, a tool that keeps a cluster in step with Git, can install from either.

The image is already in `ghcr.io`, signed with cosign, a tool from the Sigstore project that signs images without a key you have to keep. GitHub also attests it, which records which workflow built it.

## Decision

Each release pushes the chart to `oci://ghcr.io/adegoodyer/charts/smm`, with the chart's version and its `appVersion` both set to the release. The release workflow signs it with cosign and attests it, the same way as the image. You install it with:

```bash
helm install smm oci://ghcr.io/adegoodyer/charts/smm --version 1.1.0
```

## Considered

- A chart repository on GitHub Pages - not chosen because it's one more site to publish and keep up to date, with an `index.yaml` that has to be rewritten for each release. Signing it would also need a separate key.
- Leaving the chart in the repository only - not chosen because installing then needs a clone and a path, with no way to name a version.

## Consequences

- The image and the chart sit together in `ghcr.io`, are signed the same way and can be checked with the same tools, such as `gh attestation verify`.
- Helm older than 3.8 can't install it. Helm 3.8 came out in 2022.
- Until the first release there's no published chart, so the docs keep the steps for installing from a clone.
