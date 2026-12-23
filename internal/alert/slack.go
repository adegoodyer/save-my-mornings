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
	"strings"
	"unicode/utf8"
)

// Message is one alert. Lines and the command may hold text from advisories and collectors, so a
// sender has to show them as plain text that can't mention anyone, link anywhere or look like
// something else.
type Message struct {
	Heading string
	Lines   []string
	Command string // what shows more, such as smm explain CVE-2026-1234
}

// Sender delivers messages somewhere a person sees them.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Slack sends to one channel through an incoming webhook.
type Slack struct {
	URL    string // secret: anyone with it can post to the channel
	Client *http.Client
}

// Send posts m as plain text blocks. Only the notification text is read by Slack as formatting,
// so it's escaped.
func (s Slack) Send(ctx context.Context, m Message) error {
	plain := func(text string, most int) map[string]any {
		return map[string]any{"type": "plain_text", "text": cut(text, most), "emoji": false}
	}
	blocks := []map[string]any{
		{"type": "header", "text": plain(m.Heading, 150)},
		{"type": "section", "text": plain(strings.Join(m.Lines, "\n"), 2900)},
	}
	if m.Command != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{plain("More: "+m.Command, 2900)}})
	}
	body, err := json.Marshal(map[string]any{"text": escape(cut(m.Heading, 150)), "blocks": blocks, "unfurl_links": false, "unfurl_media": false})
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

// escape stops Slack reading <!channel>, <@someone>, <https://link|text> and &-codes.
func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func cut(s string, most int) string {
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	r := []rune(s)
	return string(r[:most-1]) + "…"
}
