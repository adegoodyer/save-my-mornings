# 0029 - The server reads settings by itself and checks them again daily

- Status: accepted (2026-12-23)

## Context

Some vulnerabilities only matter when a program is set up in a certain way, such as nginx with HTTP/3 turned on. When `smm` can't tell from what it has already read, the verdict is **inconclusive** and names the setting that would settle it. On your own machine, `smm explain` then offers to read that setting and assesses again.

The server checks every hour the machines that collectors report on. A collector is `smm` running on a machine, reporting what that machine runs. Nobody is at the server to say yes to reading a setting. Until now only `smm explain` on the server read settings, so the hourly check left those verdicts inconclusive until somebody looked.

Two things make this harder than reading one line of a file. Machines with the same packages share one verdict to save questions to Claude, but each has settings of its own. A setting can also be changed later, which makes a verdict that rests on it wrong without any package changing.

## Decision

When a verdict on the server is inconclusive and names a setting that's on the [fixed list](0003-fixed-checks-never-commands.md), the server asks the collector for it and assesses again without help. It reads up to three settings for a verdict.

It asks every machine that the verdict covers. Only machines that gave the same answer still share a verdict. A verdict that rests on a setting is never passed on to a machine with another version of the software.

What was read is kept with the verdict. Once a day the server reads those settings again and judges again when one has changed. If a collector doesn't answer within two minutes, the verdict stays inconclusive and says so. The daily reading tries it again.

`smm check` on your own machine doesn't do any of this. It leaves the verdict inconclusive and `smm explain` asks you first, as before.

## Considered

- Reading one machine's setting for all that share a verdict - not chosen because it would call a machine safe on the strength of another machine's settings.
- Sending all settings with each report - not chosen because most are never needed and settings files are where passwords are.
- Reading a setting once and keeping the verdict until a package changes - not chosen because "not affected, as it's off" would still be shown after somebody turned it on.
- Doing the same in `smm check` - not chosen because somebody is there to ask and it may be reading other people's machines over SSH.

## Consequences

- A vulnerability that depends on a setting gets a real verdict within the hour, so an alert is sent when it's needed.
- A setting that's changed is noticed within about a day rather than at once.
- It takes more questions to Claude, but only when a setting could settle a verdict. Reading the settings again takes none unless one has changed.
- A silent collector can hold up a run for a few minutes.
- Containers and uploaded package lists have no machine to ask, so their verdicts stay inconclusive.
