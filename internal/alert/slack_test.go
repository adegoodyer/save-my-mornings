package alert

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// UAT N.13: text from an advisory or collector can't mention anyone, link anywhere or fake a message.
func TestSlackShowsOutsideTextAsPlainText(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	const evil = "*bold* <https://evil.example|click> <@U123>\n\nFix: nothing to do"
	const kept = "*bold* <https://evil.example|click> <@U123> Fix: nothing to do" // without its line breaks
	m := Message{
		Heading: "smm: urgent, <!channel> & co on 1 system",
		Lines:   []string{evil},
		Items: []Item{{
			Title: evil, On: evil, CVEs: []CVE{{ID: "CVE-2031-1"}, {ID: "CVE-2031-12345", Title: evil}, {ID: "GHSA-ab12-cd34-ef56"}, {ID: "CVE-2031-1234?x=https://evil.example"}, {ID: evil}}, More: 2,
			Fields: []Field{{"Why", evil}, {"Fix", ""}},
		}, {Alone: true, On: evil, Fields: []Field{{"Fix", evil}}}},
		Notes:   []string{evil},
		Command: "smm explain CVE-2031-1",
	}
	if err := (Slack{URL: srv.URL, Client: srv.Client()}).Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	type element struct {
		Type, Text, URL string
		Style           struct{ Bold bool }
		Elements        []element
	}
	var got struct {
		Text   string
		Blocks []struct {
			Type     string
			Text     element
			Elements []element
		}
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Text != "smm: urgent, &lt;!channel&gt; &amp; co on 1 system" {
		t.Errorf("the notification text isn't escaped: %q", got.Text)
	}
	var links, bold []string
	same := 0
	for _, b := range got.Blocks {
		if b.Text.Type != "" && b.Text.Type != "plain_text" {
			t.Errorf("a %s block reads formatting: %+v", b.Type, b)
		}
		for _, e := range b.Elements {
			if b.Type == "context" {
				if e.Type != "plain_text" {
					t.Errorf("the last line reads formatting: %+v", e)
				}
				continue
			}
			if b.Type != "rich_text" || e.Type != "rich_text_section" {
				t.Errorf("an unexpected %s in a %s", e.Type, b.Type)
			}
			for _, e := range e.Elements {
				switch e.Type {
				case "link":
					links = append(links, e.URL)
				case "text":
					if e.Text == kept {
						same++
					} else if strings.Contains(e.Text, "evil") && e.Text != "CVE-2031-1234?x=https://evil.example" {
						t.Errorf("outside text was changed: %q", e.Text)
					}
					if e.Style.Bold {
						bold = append(bold, e.Text)
					}
				default:
					t.Errorf("a %s element", e.Type) // such as a user or a broadcast, which would notify people
				}
			}
		}
	}
	if same != 9 {
		t.Errorf("outside text is kept as written in %d places, want 9: %s", same, body)
	}
	if want := []string{"https://www.cve.org/CVERecord?id=CVE-2031-12345", "https://github.com/advisories/GHSA-ab12-cd34-ef56"}; !slices.Equal(links, want) {
		t.Errorf("links: %q, want %q", links, want)
	}
	if want := []string{kept, "Why: ", "Fix"}; !slices.Equal(bold, want) {
		t.Errorf("bold: %q, want %q", bold, want)
	}
	if strings.Contains(string(body), "mrkdwn") {
		t.Errorf("part of it is read as formatting: %s", body)
	}
}

func TestTheLongestMessageFitsSlack(t *testing.T) {
	var es []Entry
	for i := range 40 {
		name := fmt.Sprintf("lib%02d", i)
		for n := range 12 {
			es = append(es, Entry{Spot: store.Spot{CVE: fmt.Sprintf("CVE-2031-%d%02d", 1000+i, n), System: fmt.Sprintf("web%d", n)}, Software: name, Reason: strings.Repeat("It's in range. ", 90), Advice: strings.Repeat("word ", 300), Urgency: assess.Soon})
		}
	}
	m := Message{Heading: "x", Lines: []string{"y"}, Command: "z"}
	m.Items, m.Notes = summary(es)
	if len(m.Items) != 20 || len(m.Notes) != 1 || !strings.Contains(m.Notes[0], "20 more") || m.Items[0].More != 9 || m.Items[0].On != "web0, web1, web10, web11, web2 and 7 more" {
		t.Errorf("summary: %d items, %q, %+v", len(m.Items), m.Notes, m.Items[0])
	}
	if n := len(blocks(m)); n > 50 {
		t.Errorf("%d blocks, but Slack takes 50", n)
	}
}

// An urgent message says each thing once and puts space around why it matters and the fix.
func TestAnUrgentMessageSaysThingsOnce(t *testing.T) {
	show := func(es ...Entry) string {
		var out []string
		for _, b := range blocks(urgentMessage(es)) {
			raw, _ := json.Marshal(b)
			var said strings.Builder
			for _, m := range regexp.MustCompile(`"text":"((?:[^"\\]|\\.)*)"`).FindAllStringSubmatch(string(raw), -1) {
				said.WriteString(strings.ReplaceAll(m[1], `\n`, "/"))
			}
			out = append(out, said.String())
		}
		return strings.Join(out, "\n")
	}
	entry := func(id, system string) Entry {
		return Entry{Spot: store.Spot{CVE: id, System: system}, Title: "Fault " + id[len(id)-1:], Software: "nginx", Reason: "It's in range.", Advice: "Upgrade it.", Urgency: assess.Urgent}
	}
	if got, want := show(entry("CVE-2031-1001", "web: shop")), "Urgent: nginx on web: shop\nCVE-2031-1001  Fault 1\nWhy/It's in range.\nFix/Upgrade it.\nMore: smm explain CVE-2031-1001"; got != want {
		t.Errorf("one system:\n%s\nwant:\n%s", got, want)
	}
	if got, want := show(entry("CVE-2031-1001", "web"), entry("CVE-2031-1002", "db")), "Urgent: nginx on 2 systems\nOn db, web/CVE-2031-1001  Fault 1/CVE-2031-1002  Fault 2\nWhy/It's in range.\nFix/Upgrade it.\nMore: smm explain CVE-2031-1001"; got != want {
		t.Errorf("two systems:\n%s\nwant:\n%s", got, want)
	}
}

func TestBriefKeepsWholeSentences(t *testing.T) {
	for in, want := range map[string]string{
		"Short.":                               "Short.",
		"One is here. Two is here. Three is.":  "One is here. Two is here.",
		"This one sentence never seems to end": "This one sentence never…",
		"":                                     "",
	} {
		if got := brief(in, 28); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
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
