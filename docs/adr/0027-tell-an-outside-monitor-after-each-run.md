# 0027 - Tell an outside monitor after each run instead of waiting to be asked

- Status: accepted (2026-12-23)

## Context

The server, `smm server`, tells you when something about `smm` itself goes wrong, such as a collector going quiet or Claude not answering. It can't tell you that it has stopped itself, because then nothing is running to send the message. The requirements ask that you find out when the server stops working too.

That needs something outside the server. Monitoring services work in one of two ways. Some ask a service at an address every few minutes and alert when it doesn't answer, which would mean asking the server's `/healthz`. Others wait to be contacted, which is called a push or a heartbeat. They alert when the contacts stop. Uptime Kuma, a monitor that many people run themselves, does both. healthchecks.io, a hosted service, waits to be contacted.

The server usually runs in a cluster on a private network, where `/healthz` is often only reachable from inside it.

## Decision

With `heartbeat.url` set, the server contacts that address after each hourly run that finishes without an error. The monitoring service is set to expect a contact every hour or so, with some margin. It alerts if one doesn't come. A run that fails sends nothing, so failing runs show up there as well as in Slack. The address usually holds a token, so the chart reads it from a Secret and the server never writes it to its log.

## Considered

- The monitor asking `/healthz` - not chosen because it means making the server reachable from wherever the monitor runs, which is often outside the cluster. A server that's up but whose runs keep failing would also still answer, so the monitor wouldn't notice.
- Only the alerts the server sends itself - not chosen because they stop when the server stops, which is exactly the failure this is for.

## Consequences

- Nothing needs to reach into the cluster, so no address or port has to be opened for monitoring.
- The heartbeat says that a run finished, not only that the process is alive, so a server that can't reach the CVE list is noticed too.
- You set up the monitor yourself, with an interval a little longer than the server's `every`, which is 1 hour by default.
