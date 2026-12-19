package match

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

// Book holds the other names that packages go by. It's learned once and kept, as names
// rarely change.
type Book map[string]Names

// Names are what CVE records might call a package.
type Names struct {
	Same   []string `json:"same"`    // the same software
	PartOf []string `json:"part_of"` // a larger product it's in, which only counts if the record mentions the package too
}

//go:embed names.md
var namesPrompt string

const namesSchema = `{"type":"object","additionalProperties":false,"required":["packages"],"properties":{"packages":{"type":"array","items":{
"type":"object","additionalProperties":false,"required":["package","same","part_of"],"properties":{"package":{"enum":["PACKAGES"]},
"same":{"type":"array","maxItems":6,"items":{"type":"string"}},"part_of":{"type":"array","maxItems":6,"items":{"type":"string"}}}}}}}`

// Key is what a package is filed under: its source package, without a version. OpenSSL goes
// by the same names in every distribution, so it's asked about once.
func Key(p collect.Package) string {
	kind := p.Type
	if kind == "deb" || kind == "rpm" || kind == "apk" {
		kind = "package"
	}
	name := p.Name
	if p.Source != "" {
		name = p.Source
	}
	return kind + " " + strings.ToLower(name)
}

// Unknown gives the packages whose names still have to be learned. Libraries don't need it,
// and a private image's name never leaves.
func (b Book) Unknown(systems []collect.Inventory) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range systems {
		for _, p := range s.Packages {
			k := Key(p)
			if _, known := b[k]; known || seen[k] || p.Private || p.Type == "kernel" || slices.Contains(libraries, p.Type) {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// Learn asks for the names of packages, a batch at a time. What was learned before an error
// is kept.
func (b Book) Learn(ctx context.Context, m assess.Model, keys []string, batch, parallel int) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var first error
	slots := make(chan struct{}, parallel)
	for part := range slices.Chunk(keys, batch) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			got, err := ask(ctx, m, part)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && first == nil {
				first = err
			}
			for k, names := range got {
				b[k] = names
			}
		})
	}
	wg.Wait()
	return first
}

func ask(ctx context.Context, m assess.Model, keys []string) (Book, error) {
	quoted, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	schema := strings.Replace(namesSchema, `["PACKAGES"]`, string(quoted), 1)
	raw, err := m.Ask(ctx, namesPrompt, schema, string(quoted))
	if err != nil {
		return nil, err
	}
	var a struct {
		Packages []struct {
			Package string
			Names
		}
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("the answer isn't a list of names: %w", err)
	}
	got := Book{}
	for _, p := range a.Packages {
		if slices.Contains(keys, p.Package) {
			got[p.Package] = p.Names
		}
	}
	// a package left out isn't known, so it's asked about again next time
	if n := len(keys) - len(got); n > 0 {
		return got, fmt.Errorf("%d of %d packages got no names", n, len(keys))
	}
	return got, nil
}
