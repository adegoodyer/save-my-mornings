package alert

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// UAT N.13: text from an advisory or collector can't mention anyone, link anywhere or fake a message.
func TestSlackShowsOutsideTextAsPlainText(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	m := Message{Heading: "smm: urgent, <!channel> & co on 1 system", Lines: []string{"Why: *bold* <https://evil.example|click> <@U123>"}, Command: "smm explain CVE-2031-1"}
	if err := (Slack{URL: srv.URL, Client: srv.Client()}).Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Text   string
		Blocks []struct {
			Type     string
			Text     struct{ Type, Text string }
			Elements []struct{ Type, Text string }
		}
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Text != "smm: urgent, &lt;!channel&gt; &amp; co on 1 system" {
		t.Errorf("the notification text isn't escaped: %q", got.Text)
	}
	for _, b := range got.Blocks {
		if b.Text.Type != "" && b.Text.Type != "plain_text" {
			t.Errorf("a %s block reads formatting: %+v", b.Type, b)
		}
		for _, e := range b.Elements {
			if e.Type != "plain_text" {
				t.Errorf("an element reads formatting: %+v", e)
			}
		}
	}
	if len(got.Blocks) < 2 || got.Blocks[1].Text.Text != m.Lines[0] || strings.Contains(string(body), `"mrkdwn"`) {
		t.Errorf("the lines should be kept as written, as plain text: %s", body)
	}
}

func TestSlackErrorsDontShowTheWebhook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "invalid_token", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	secret := srv.URL + "/services/T000/B000/secretpart"
	err := (Slack{URL: secret, Client: srv.Client()}).Send(t.Context(), Message{Heading: "x"})
	if err == nil || !strings.Contains(err.Error(), "invalid_token") || strings.Contains(err.Error(), "secretpart") {
		t.Errorf("a refusal: %v", err)
	}
	srv.Close()
	err = (Slack{URL: secret, Client: &http.Client{}}).Send(t.Context(), Message{Heading: "x"})
	if err == nil || strings.Contains(err.Error(), "secretpart") {
		t.Errorf("an unreachable webhook: %v", err)
	}
}
