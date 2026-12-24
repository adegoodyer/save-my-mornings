// Package alert tells a person when something needs them: urgent entries at once and the rest in
// one message each morning, never the same thing twice.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Message is one alert. Any part of it may hold text from advisories and collectors, so a sender
// has to show it exactly as written: it can't mention anyone, link anywhere or set its own
// formatting. The sender adds bold and links itself.
type Message struct {
	Heading string
	Lines   []string // paragraphs before the items
	Items   []Item
	Notes   []string // paragraphs after the items
	Command string   // what shows more, such as smm explain CVE-2026-1234
}

// Item is one thing in a message, such as a piece of software with its vulnerabilities.
type Item struct {
	Title   string
	Urgency string // only when the heading doesn't say it
	On      string // which systems
	CVEs    []CVE
	More    int // how many CVEs aren't listed
	Fields  []Field
	Alone   bool // the message is only about this, so each field gets space around it
}

// CVE is a vulnerability's number and what it's called, if there's room for that.
type CVE struct{ ID, Title string }

// Field is a labelled paragraph. Without a label it's only the text.
type Field struct{ Label, Text string }

// Sender delivers messages somewhere a person sees them.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Slack sends to one channel through an incoming webhook.
type Slack struct {
	URL    string // secret: anyone with it can post to the channel
	Client *http.Client
}

// Send posts m as rich text blocks. Bold and links are elements of their own there, so Slack shows
// the text in them as written. Only the notification text is read as formatting, so it's escaped.
func (s Slack) Send(ctx context.Context, m Message) error {
	body, err := json.Marshal(map[string]any{"text": escape(cut(m.Heading, 150)), "blocks": blocks(m), "unfurl_links": false, "unfurl_media": false})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the Slack webhook isn't an address") // never the address itself, which is the secret
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("couldn't reach Slack: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	said, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack answered %s: %s", resp.Status, strings.TrimSpace(string(said)))
	}
	return nil
}

// blocks lays m out: a heading, then each item with a line between them. Slack takes up to 50.
func blocks(m Message) []map[string]any {
	plain := func(text string, most int) map[string]any {
		return map[string]any{"type": "plain_text", "text": cut(text, most), "emoji": false}
	}
	out := []map[string]any{{"type": "header", "text": plain(m.Heading, 150)}}
	if len(m.Lines) > 0 {
		out = append(out, rich(paragraphs(m.Lines)))
	}
	for i, it := range m.Items {
		if i > 0 || len(m.Lines) > 0 {
			out = append(out, map[string]any{"type": "divider"})
		}
		if top := it.top(); len(top) > 0 {
			out = append(out, rich(top))
		}
		for _, f := range it.Fields {
			if it.Alone && f.Text != "" {
				out = append(out, rich(f.lines(true)))
			}
		}
	}
	if len(m.Notes) > 0 {
		out = append(out, map[string]any{"type": "divider"}, rich(paragraphs(m.Notes)))
	}
	if m.Command != "" {
		out = append(out, map[string]any{"type": "context", "elements": []any{plain("More: "+m.Command, 2900)}})
	}
	return out
}

func text(s string, bold bool) map[string]any {
	e := map[string]any{"type": "text", "text": s}
	if bold {
		e["style"] = map[string]bool{"bold": true}
	}
	return e
}

// outside is text that somebody else may have written. Its line breaks are dropped, so that it can't
// start a line that looks like one of ours.
func outside(s string) map[string]any {
	return text(cut(strings.Join(strings.Fields(s), " "), 1500), false)
}

func paragraphs(lines []string) [][]any {
	var out [][]any
	for _, l := range lines {
		out = append(out, []any{outside(l)})
	}
	return out
}

// top is everything above the fields that have a block of their own.
func (it Item) top() [][]any {
	var out [][]any
	var l []any
	if it.Title != "" {
		l = append(l, text(cut(strings.Join(strings.Fields(it.Title), " "), 200), true))
	}
	if it.Urgency != "" {
		l = append(l, text(", "+it.Urgency, false))
	}
	if it.On != "" && len(l) > 0 {
		l = append(l, text(" on ", false), outside(it.On))
	} else if it.On != "" {
		l = append(l, text("On ", false), outside(it.On))
	}
	if len(l) > 0 {
		out = append(out, l)
	}
	out = append(out, it.cves()...)
	if !it.Alone {
		for _, f := range it.Fields {
			if f.Text != "" {
				out = append(out, f.lines(false)...)
			}
		}
	}
	return out
}

// cves puts those with a title on a line each and the others on one line.
func (it Item) cves() [][]any {
	var out [][]any
	var l []any
	for _, c := range it.CVEs {
		if c.Title != "" {
			out = append(out, []any{reference(c.ID), text("  ", false), outside(c.Title)})
			continue
		}
		if len(l) > 0 {
			l = append(l, text(", ", false))
		}
		l = append(l, reference(c.ID))
	}
	if it.More > 0 {
		more := fmt.Sprintf("and %d more", it.More)
		if len(l) > 0 {
			more = " " + more
		}
		l = append(l, text(more, false))
	}
	if len(l) > 0 {
		out = append(out, l)
	}
	return out
}

// lines gives a field with its label on the same line or above it.
func (f Field) lines(above bool) [][]any {
	switch {
	case f.Label == "":
		return [][]any{{outside(f.Text)}}
	case above:
		return [][]any{{text(f.Label, true)}, {outside(f.Text)}}
	}
	return [][]any{{text(f.Label+": ", true), outside(f.Text)}}
}

var (
	cveID  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	ghsaID = regexp.MustCompile(`^GHSA(-[0-9a-z]{4}){3}$`)
)

// reference links to a vulnerability's public page. Only an ID with the exact shape of one is a
// link, so the address never holds anything else.
func reference(id string) map[string]any {
	switch {
	case cveID.MatchString(id):
		return map[string]any{"type": "link", "url": "https://www.cve.org/CVERecord?id=" + id, "text": id}
	case ghsaID.MatchString(id):
		return map[string]any{"type": "link", "url": "https://github.com/advisories/" + id, "text": id}
	}
	return outside(id)
}

// rich is a block with each line on a line of its own.
func rich(lines [][]any) map[string]any {
	var all []any
	for i, l := range lines {
		if i > 0 {
			all = append(all, text("\n", false))
		}
		all = append(all, l...)
	}
	return map[string]any{"type": "rich_text", "elements": []any{map[string]any{"type": "rich_text_section", "elements": all}}}
}

// escape stops Slack reading <!channel>, <@someone>, <https://link|text> and &-codes.
func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// brief keeps the whole sentences that fit. If even the first doesn't, it stops at a word.
func brief(s string, most int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	head := string([]rune(s)[:most])
	if i := strings.LastIndex(head, ". "); i > 0 {
		return head[:i+1]
	}
	if i := strings.LastIndex(head, " "); i > 0 {
		head = head[:i]
	}
	return head + "…"
}

func cut(s string, most int) string {
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	r := []rune(s)
	return string(r[:most-1]) + "…"
}
