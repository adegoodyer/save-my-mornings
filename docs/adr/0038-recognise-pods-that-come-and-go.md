# 0038 - Recognise pods that come and go as the same system

- Status: accepted (2026-12-25)

## Context

A cluster's report lists each container under the name of what runs it, such as a Deployment. That name stays the same when the container is replaced, so its vulnerabilities do too.

Some pods have no such name. A program that runs CI jobs starts a pod for each job and gives it a name with random letters at its end. A scheduled job gets the time in its name. The server took each one for a system it had never seen. On a cluster with CI runners it asked the model again about the same 25 vulnerabilities whenever a new runner started, then marked them as gone when the job ended. An urgent one could also have been sent to Slack again for every job.

Which programs do this can't be listed, because anyone can write one.

## Decision

- **Made-up parts of a name are left out.** These are the random letters that Kubernetes adds, a hash, the time and a random ID. It only happens for pods that don't belong to something with a lasting name, such as a Deployment or a StatefulSet.
- **Pods that a node starts by itself are listed by their own name** without the node's, so that replacing a node doesn't make their vulnerabilities new again.
- **The cluster's collector remembers short-lived systems for two days** after it last saw one running and keeps reporting them. Two days covers a job that runs every night. Everything else is gone as soon as it's removed.
- **One whose packages weren't read isn't remembered**, because nothing is known about it yet.

## Considered

- Following what owns the pod up to something with a lasting name - not chosen because each program has its own kinds, so the collector would need permission to read every kind in the cluster.
- Leaving short-lived pods out - not chosen because CI jobs often run other people's code with passwords at hand, so what's in them matters.
- Only leaving out the made-up parts - not chosen because the system would still be gone between two jobs and come back as new.
- Letting the server wait before it calls a system gone - not chosen because it can't tell a CI job from a Deployment that somebody removed, which should disappear at once.

## Consequences

- Several pods of the same kind that run the same image are one system. How the first one can be reached counts for all of them, as it already did for the pods of one Deployment.
- A person's own name that looks random is shortened as well, such as `web-x7k2m`. The container is still checked.
- Vulnerabilities in a CI runner stay open for up to two days after the last job, even if the runner was removed for good.
- The collector forgets these systems when it restarts, so they can be asked about once more.
- `smm check` on your own machine uses the same names but has no such memory. It only sees the jobs that run at that moment.
- Systems whose names change are new to the server once, when it gets the first report from this version.
