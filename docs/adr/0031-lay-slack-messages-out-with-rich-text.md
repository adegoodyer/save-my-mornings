# 0031 - Lay Slack messages out with rich text

- Status: accepted (2026-12-24)

## Context

[ADR 0023](0023-send-alerts-through-a-slack-incoming-webhook.md) decided that the server, `smm server`, sends its Slack messages as plain text. Parts of each message come from security advisories and from the machines it checks, so strangers could have written them. Plain text can't notify a whole channel or hide a link.

That kept messages safe but made them hard to read. The morning message covers several pieces of software and arrived as one block of text, with no spacing, no bold and explanations that stopped in the middle of a sentence. An alert that's hard to read is easily ignored.

Slack has two ways to add formatting. In the first, called mrkdwn, the formatting is written inside the text with characters such as `*`. In the second, called rich text, a message is a list of pieces, where each piece says separately whether it's bold or a link. Slack shows the text inside a piece exactly as written.

## Decision

Messages are sent as rich text. The server decides what's bold and what's a link, while text from outside only ever goes in as the text of a piece.

- Each piece of software has its name in bold, how urgent it is, the systems it's on, its CVEs, why it matters and the fix, with a line between one and the next.
- A CVE links to its public page only when it has the exact shape of a CVE or GitHub advisory number. No other links are made.
- Line breaks in outside text are removed, so that it can't start a line that looks like one of the server's own.
- Long explanations in a summary keep the whole sentences that fit.
- The heading, the last line and the notification stay as ADR 0023 describes.

## Considered

- Staying with plain text and only adding blank lines - not chosen because without bold or links the parts of a message still look alike.
- mrkdwn with outside text escaped - not chosen for the reason in ADR 0023: escaping doesn't cover characters such as `*` and `_`, so outside text could still change how a message looks.

## Consequences

- The names of software and the labels stand out, so a message can be skimmed.
- Outside text still can't mention anyone, make a link or add formatting. An automated test checks each of these.
- Another destination, such as email, would need its own way to show items, because a message is now made of parts instead of lines.
