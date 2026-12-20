package investigate

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

var (
	//go:embed search.md
	searchPrompt string
	//go:embed search.json
	searchSchema string
	//go:embed read.md
	readPrompt string
	//go:embed read.json
	readSchema string
)

const (
	maxPages    = 8
	maxPageText = 24_000
)

type page struct {
	ID   string `json:"id"`
	URL  string `json:"address"`
	Text string `json:"text"`
}

// Research adds what only a person or Claude would find. One Claude call searches and only
// gives addresses. Code fetches those pages, then another call with no tools picks out what
// they say. Nothing is kept unless its words are on the page.
func (b Builder) Research(ctx context.Context, c *CaseFile) error {
	raw, err := b.Web.Get(ctx, recordPage(c.CVE))
	if len(raw) == 0 {
		return err
	}
	r, err := cve.Parse(raw)
	if err != nil {
		return err
	}
	failed := func(err error) error {
		c.Gaps = append(c.Gaps, "the web wasn't searched: "+err.Error())
		return err
	}
	input, err := json.Marshal(map[string]string{"cve": c.CVE, "record": c.Record})
	if err != nil {
		return err
	}
	answer, err := b.Search.Ask(ctx, searchPrompt, searchSchema, string(input))
	if err != nil {
		return failed(err)
	}
	var found struct{ Pages []string }
	if err := json.Unmarshal(answer, &found); err != nil {
		return failed(err)
	}

	pages := b.fetch(ctx, c.CVE, r, found.Pages)
	if len(pages) == 0 {
		if len(found.Pages) > 0 {
			c.Gaps = append(c.Gaps, "none of the pages that a search found could be read")
		}
		return nil
	}
	ids := make([]string, len(pages))
	for i, p := range pages {
		ids[i] = strconv.Quote(p.ID)
	}
	input, err = json.Marshal(map[string]any{"cve": c.CVE, "record": c.Record, "pages": pages})
	if err != nil {
		return err
	}
	answer, err = b.Read.Ask(ctx, readPrompt, strings.Replace(readSchema, `"PAGE_IDS"`, strings.Join(ids, ", "), 1), string(input))
	if err != nil {
		return failed(err)
	}
	var read struct{ Findings []finding }
	if err := json.Unmarshal(answer, &read); err != nil {
		return failed(err)
	}
	c.add(read.Findings, pages, vendorsFrom(vendorLinks(r)))
	c.finish()
	return nil
}

// fetch gets the pages that can be read and that name this CVE.
func (b Builder) fetch(ctx context.Context, id string, r cve.Record, addresses []string) []page {
	// the vendor's own page matters most, so it doesn't depend on a search finding it
	var want []string
	for _, a := range append(vendorLinks(r), addresses...) {
		u, err := url.Parse(a)
		if err != nil || checkURL(u) != nil {
			continue
		}
		u.Fragment = ""
		if a = u.String(); !slices.Contains(want, a) && len(want) < maxPages+2 {
			want = append(want, a)
		}
	}
	texts := make([]string, len(want))
	var wg sync.WaitGroup
	for i, a := range want {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			raw, _ := b.Web.Get(ctx, a)
			texts[i] = around(pageText(raw), id, maxPageText)
		})
	}
	wg.Wait()
	var out []page
	for i, t := range texts {
		if t != "" {
			out = append(out, page{ID: fmt.Sprintf("P%d", len(out)+1), URL: want[i], Text: t})
		}
	}
	return out
}

// around cuts a long page down to the part that starts a little before the CVE is first
// named. It's empty if it never is: such a page could be about anything.
func around(text, id string, most int) string {
	at := strings.Index(strings.ToUpper(text), strings.ToUpper(id))
	if at < 0 || at > len(text) {
		return ""
	}
	if len(text) <= most {
		return text
	}
	start := max(0, at-most/4)
	return strings.ToValidUTF8(text[start:min(len(text), start+most)], "")
}

type finding struct {
	Page, Kind, Quote, Origin string
	FirstHand                 bool `json:"first_hand"`
}

// add keeps the findings whose quote is on the page they name.
func (c *CaseFile) add(findings []finding, pages []page, vendors vendorPages) {
	for _, f := range findings {
		i := slices.IndexFunc(pages, func(p page) bool { return p.ID == f.Page })
		if i < 0 || !quoted(pages[i].Text, f.Quote) {
			continue
		}
		p := pages[i]
		name, trust := vendors.sourceOf(p.URL)
		from := Source{Name: name, URL: p.URL, Trust: trust}
		switch f.Kind {
		case "condition", "versions":
			kind := Condition
			if f.Kind == "versions" {
				kind = Advisory
			}
			c.Items = append(c.Items, Item{Kind: kind, Text: f.Quote, From: from})
		case "workaround":
			c.Items = append(c.Items, Item{Kind: Workaround, Text: f.Quote, From: from})
		case "exploit", "attacks":
			s := Sign{Means: Says, Text: f.Quote, From: from, Origin: origin(f, p.URL)}
			if f.Kind == "attacks" {
				s.Means = Attacks
			}
			c.Signs = append(c.Signs, s)
		}
	}
}

// secondHand is the origin of pages that repeat something without saying whose it is. They
// may well be repeating a source that's already here, so they only count if there's no other.
const secondHand = "not said"

func origin(f finding, address string) string {
	if f.FirstHand {
		return originOf(address)
	}
	if strings.Contains(f.Origin, "://") {
		return originOf(f.Origin)
	}
	// a name can't be matched with an address for certain, so it isn't a source of its own
	return secondHand
}

// quoted reports whether the words are on the page. Very short ones would be on any page.
func quoted(text, quote string) bool {
	quote = strings.Join(strings.Fields(quote), " ")
	return len(quote) >= 15 && strings.Contains(strings.Join(strings.Fields(text), " "), quote)
}
