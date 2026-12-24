# 0034 - Say when a cluster has routes that smm can't read

- Status: accepted (2026-12-24)

## Context

How a container can be reached decides how urgent a problem is, so `smm` reads the routes into a Kubernetes cluster. Kubernetes has a standard kind of route called Ingress and a newer one called Gateway API. Many clusters use something else as well, which adds kinds of its own. `smm` only knew Traefik's.

On a cluster with any other kind, `smm` said nothing about those routes. A system that's on the internet through one of them could then be taken for one that only its own network can reach, which lowers its urgency.

## Decision

`smm` reads the routes of Istio and OpenShift too, along with Gateway API's gRPC, TLS and TCP routes and Traefik's TCP routes. An Istio route only counts when it names a gateway, because without one it's for traffic inside the cluster.

It asks the cluster which kinds it has and only reads those. If the cluster has one that `smm` knows of but can't read, it says so as a gap. Every container behind a Service also gets the fact that such a route may lead to it, even from the internet. That stops it from being treated as private. These are Apache APISIX, Contour, Emissary-ingress, Gloo Gateway, Knative, Kong, NGINX Ingress Controller and Skipper.

## Considered

- Reading every kind there is - not chosen because each has its own format to follow and keep working. One can be added when somebody needs it.
- Only reporting the gap, without the fact on each container - not chosen because the verdict and its urgency rest on facts, so the urgency would still be too low.
- Checking whether any such route exists first - not chosen because it needs permission to read each of those kinds. An installed one is nearly always in use.

## Consequences

- A cluster with one of these installed but unused has some systems treated as if they might be public. That can make a problem look more urgent than it is but never less.
- A kind of route that isn't on either list still goes unmentioned. Tunnels do too, as before.
- On clusters that are read with `kubectl`, a check makes one more request to find out which kinds there are but skips the ones that aren't there.
