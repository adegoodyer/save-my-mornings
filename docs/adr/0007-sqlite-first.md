# 0007 - Keep data in SQLite, a database in a single file

- Status: accepted (2026-12-18)
- Recorded: 2026-12-23, from the design's decisions table, the roadmap and git history

## Context

Both the command-line tool and the server need to remember verdicts, their evidence, what has been checked and which CVE list changes have been read. The server is meant to run as a single copy to begin with.

## Decision

Data lives in SQLite, a database that is kept in one file.

- The command-line tool keeps `~/.local/state/smm/<profile>/smm.db`, which only your own user account can read. `smm status` and `smm history` only read from it, so they answer instantly (requirement N7 asks for under a second).
- The server keeps its database in one SQLite file on its volume. Built on 2026-12-22, it records each hourly run there. The code uses `modernc.org/sqlite`.
- The server starts its own hourly run instead of leaving it to Kubernetes, because SQLite works best when one program writes to it.

## Considered

- PostgreSQL - not chosen to begin with because one copy of the server is enough. The [roadmap](../04-roadmap.md#later) keeps it for high availability, where several copies of the server would share a Postgres database and Kubernetes would choose which one does the hourly run.

## Consequences

- One copy is enough because being off for a few minutes does little harm: collectors keep their reports and the server catches up.
- Running two copies of the server at once is not supported until the database changes.
- The database lists your weak spots, so it needs private storage, a login in front of the API and no appearance in logs (see the security table in the [design](../02-design.md#security)).
