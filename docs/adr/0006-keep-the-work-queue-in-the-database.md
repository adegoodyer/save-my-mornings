# 0006 - Keep the list of work to do in the server's database

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table and git history

## Context

The server has work to do when the hourly run starts, when a collector reports a change and when you answer something. That work must survive the server restarting. Each collector sends only a few messages a day.

## Decision

Each piece of work is written to the server's database first, as a job and is picked up from there. There is no separate messaging system. The design describes this as the plan for the server and what is built so far keeps a record of each hourly run and the questions it leaves for collectors in the same database (see [0007](0007-sqlite-first.md)).

## Considered

- A messaging system such as NATS or Kafka - not chosen because each collector only sends a few messages a day, so a broker would be one more thing to run, secure and keep running for little benefit.

## Consequences

- Nothing is lost if the server restarts, because the work is already stored.
- If the server is off for a while, collectors hold on to their latest reports and send them when it is back and the server catches up on the CVE list for the days it missed.
- If collectors ever sent far more messages the queue would have to be revisited and the high-availability idea in the [roadmap](../04-roadmap.md#later) would need a database that several copies of the server can share.
