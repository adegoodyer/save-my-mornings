# 0024 - A profile reads either from this machine or from a server

- Status: accepted (2026-12-23)

## Context

`smm` keeps its settings in profiles, each with its own systems and its own database of results. A profile on your own machine checks its systems itself with `smm check`. Since step 2.4 there's also a server, `smm server`, which checks the machines whose collectors report to it. A collector is `smm` running on a server or virtual machine, which sends the server what that machine runs.

The requirements ask that, with a server, the same commands, `smm status`, `smm history`, `smm explain`, `smm mute` and `smm unmute`, show what the collectors see. `smm login` connects a profile to a server. That raised the question of what a logged-in profile shows: only the server's results or the server's results merged with what the profile checks itself.

The same machine can be checked both ways at once. A machine read over SSH by your morning check can also run a collector. It then has a different name in each, such as `monitor` and `civo-monitor`.

## Decision

A profile reads either from this machine or from one server, never both. After `smm login <server>`, a profile's `status`, `history`, `explain`, `mute` and `unmute` answer from the server. `smm check` explains that the server does the checking. `smm logout` makes it local again. To have both, you use two profiles, such as one that stays local and one called `server` that's logged in.

The login is kept for each profile in a file that only you can read, with the server's address and API token. The `smm server` commands use it too.

## Considered

- Merging a profile's own results with the server's - not chosen because a machine checked both ways would appear twice under different names or need rules for which result wins. A wrong rule could hide one of the two. Merging would also make a mute ambiguous, because it would be unclear which side it applies to.
- Reading from several servers in one profile - not chosen for now, because one server per person is the plan. A second profile can read from a second server.

## Consequences

- What each profile shows is clear from where it reads. `smm status -p server` is the server's view and `smm status` on a local profile is your own checks.
- Muting on a logged-in profile changes what the server alerts on. So muting something there also stops its Slack messages.
- `smm explain` on a logged-in profile runs on the server, with its own investigator and assessor. Nobody is at the server to say yes to reading a setting, so it asks the collector straight away, as the hourly check does. Those questions are the fixed checks, which only read.
- Moving from local checks to collectors means using a second profile while both run. When a collector has replaced a local check, that system can be removed from the local profile.
