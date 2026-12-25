# 0039 - Get a cloud's registry login with the pod's identity

- Status: accepted (2026-12-25)

## Context

In a Kubernetes cluster, `smm collector scanner` fetches each running image from its registry to list the packages inside. For private images it needs a login, which it takes from a file that you give it ([ADR 0035](0035-scan-every-image-a-cluster-runs.md)).

The registries of the large clouds don't work with that. Amazon ECR, Google Artifact Registry and Azure Container Registry give out logins that end after an hour to twelve hours, so a file is soon out of date. Their clusters give a pod an identity instead, which a program can swap for a new login. Syft, the tool that reads the images, can't do that but accepts a login that it's given.

## Decision

The scanner gets the login itself and gives it to Syft for that one image.

- **Amazon's own library for ECR**, because a pod can get an identity there in several ways and each request has to be signed. Google and Azure need one and two plain web requests, so they're written out.
- **Only for the cloud's own addresses.** Which login to use is decided by the image's address, which has to be one that the cloud runs itself. Whoever can start a container chooses that address, so a looser rule could send them a login.
- **A login that you gave comes first.** If the file covers the registry, the identity isn't used.
- **A refused login is tried without one**, because a public image can be read by anybody even if the identity may not pull there.
- **The collector's pod has the identity.** The chart takes annotations for its service account and labels for the pod. The guide says to allow it to pull images and nothing else.
- **Each login is kept in memory only**, until 15 minutes before it ends.

## Considered

- The clouds' login helpers, small programs that Docker can call - not chosen because Amazon's has no ready-made downloads and Azure's is archived. Each would also be one more program to keep up to date in the image.
- The clouds' libraries for all three - not chosen because Google and Azure need so little that the libraries would add more code than they save.
- Signing Amazon's requests ourselves - not chosen because a mistake there is easy to make and hard to notice.
- Reading the cluster's own image pull Secrets - not chosen because the collector never reads Secrets.
- A pod of its own for the scanner, so that the collector doesn't have the identity - not chosen because it would need a way to prove who's asking for a scan. A role that can only pull images limits the harm.

## Consequences

- Private images are covered on the three clouds once the pod has an identity. Where pods can use their node's identity, that may need no setup at all.
- It's tested against imitations of the clouds' services. Nobody has tried it on the real ones yet, which the guide says.
- Amazon's library makes the `smm` program about 6 MB larger, 33 MB instead of 27 MB.
- Registries of other clouds and those behind a domain name of your own still need a login in a file.
