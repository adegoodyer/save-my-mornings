# 0023 - Send alerts through a Slack incoming webhook

- Status: accepted (2026-12-23)

## Context

The server, `smm server`, has to tell a person when something needs them. The requirements ask for Slack. Urgent problems are sent straight away with one message for each piece of software, while the rest go in one message each morning. Nothing is sent twice unless it gets more urgent or a fix arrives. Quiet hours hold back everything except urgent problems. Slack is a chat service that many teams already use.

Slack offers two ways for a program to post. An incoming webhook is an address that Slack gives you for one channel, where anything sent to it appears. A bot token belongs to a Slack app that you install in a workspace. It can post to any channel the app is in, edit and thread its messages and read replies, depending on the permissions it's given.

The text of an alert comes partly from advisories and from what collectors report, which strangers could have written. Slack reads formatting in some of the text it shows, where `<!channel>` notifies everybody in the channel and `<https://…|text>` shows a link under other words.

## Decision

The server posts through an incoming webhook. Its address is kept in a Kubernetes Secret, which is a place for private values. The server reads it from a file, so it never appears in the server's settings, logs or errors. The part of each message that Slack reads as formatting, the notification line, is escaped. Everything else is sent as plain text, which Slack shows exactly as written, so outside text can't mention anyone, hide a link or look like another message.

The sending sits behind a small interface, so that another destination can be added without changing what's sent or when.

## Considered

- A bot token with `chat.postMessage` - not chosen because it needs a Slack app with wider permissions and nothing here needs more than posting to one channel. Editing or threading messages, which it would allow, isn't asked for.
- Other destinations first, such as email, ntfy or Microsoft Teams - not chosen because the requirements ask for Slack. The interface leaves room for them.
- Letting Slack read formatting in the whole message, with outside text escaped - not chosen because escaping only covers `&`, `<` and `>`. Characters such as `*` and `_` would still change how outside text looks, while plain text can't be read as formatting at all.

## Consequences

- Setting it up takes a webhook from Slack and one Secret. `smm server test-alert` checks it without waiting for a real vulnerability.
- Anyone who has the webhook address can post to the channel, so it has to be kept as private as a password. If it leaks, it's removed in Slack and a new one made.
- Messages can't be edited or threaded later, so a change is a new message. The server keeps a record of what it sent about each CVE on each system, so that only real changes are sent.
- Messages are plain text, so they can't use bold or links of their own. Each one ends with the `smm` command that shows more instead.
