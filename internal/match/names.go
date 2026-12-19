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

// wellKnown are names for programs that many images have and no package manager installed.
// Claude usually gives them, but once called PHP something that php-fpm is only part of. That
// would have been silence on every PHP vulnerability.
var wellKnown = map[string][]string{
	"php-fpm": {"PHP", "php-src"}, "php-cli": {"PHP", "php-src"}, "libphp": {"PHP", "php-src"}, "php": {"PHP", "php-src"},
	"node": {"Node.js", "nodejs", "Node"}, "python": {"Python", "CPython"}, "python3": {"Python", "CPython"}, "ruby": {"Ruby"}, "perl": {"Perl"},
	"openjdk": {"OpenJDK", "Java SE", "Oracle Java SE"}, "java": {"OpenJDK", "Java SE", "Oracle Java SE"}, "jre": {"OpenJDK", "Java SE", "Oracle Java SE"},
	"httpd": {"Apache HTTP Server"}, "apache2": {"Apache HTTP Server"}, "nginx": {"nginx", "NGINX Open Source"}, "postgresql": {"PostgreSQL"}, "postgres": {"PostgreSQL"},
	"mysqld": {"MySQL", "MySQL Server"}, "mysql": {"MySQL", "MySQL Server"}, "mariadb": {"MariaDB"}, "redis-server": {"Redis"}, "redis": {"Redis"}, "valkey-server": {"Valkey"},
	"linux": {"Linux Kernel", "kernel"}, "memcached": {"memcached"}, "haproxy": {"HAProxy"}, "go": {"Go standard library", "Go toolchain"}, "busybox": {"BusyBox"}, "bash": {"GNU Bash"}, "openssl": {"OpenSSL"},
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

// publicGo are the domains of open source Go projects whose module path doesn't say what a
// record would call them, such as helm.sh/helm. It's a list, as a domain that isn't on it may
// be somebody's private one and its names must not leave.
var publicGo = []string{
	"capnproto.org", "cel.dev", "cloud.google.com", "code.gitea.io", "connectrpc.com", "dario.cat", "filippo.io", "git.sr.ht", "gitea.com", "go.etcd.io",
	"go.mongodb.org", "go.mozilla.org", "go.opentelemetry.io", "go.starlark.net", "go.temporal.io", "go.uber.org", "go.yaml.in", "gocloud.dev", "google.golang.org",
	"gopkg.in", "gorm.io", "gotest.tools", "gvisor.dev", "helm.sh", "istio.io", "k8s.io", "knative.dev", "modernc.org", "mvdan.cc", "nhooyr.io", "oras.land", "sigs.k8s.io", "tailscale.com",
}

func ownDomain(p collect.Package) bool {
	host, _, _ := strings.Cut(p.Name, "/")
	return (p.Type == "golang" || p.Type == "go-module") && slices.Contains(publicGo, host)
}

// Unknown gives the packages whose names still have to be learned. Most libraries don't need
// it. A private image's name never leaves.
func (b Book) Unknown(systems []collect.Inventory) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range systems {
		for _, p := range s.Packages {
			k := Key(p)
			if _, known := b[k]; known || seen[k] || p.Private || p.Type == "kernel" || slices.Contains(libraries, p.Type) && !ownDomain(p) {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// Learn asks for the names of packages, a batch at a time. It asks twice and keeps both
// answers, as a name that's left out is silence about that software. What was learned before
// an error is kept.
func (b Book) Learn(ctx context.Context, m assess.Model, keys []string, batch, parallel int) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var first error
	slots := make(chan struct{}, parallel)
	twice := slices.Collect(slices.Chunk(keys, batch))
	backwards := slices.Clone(keys) // in other company, so it isn't simply the same question
	slices.Reverse(backwards)
	twice = slices.AppendSeq(twice, slices.Chunk(backwards, batch))
	for _, part := range twice {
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
				b[k] = b[k].and(names)
			}
		})
	}
	wg.Wait()
	return first
}

// and joins two answers. Where they disagree, the one that finds more wins.
func (n Names) and(o Names) Names {
	join := func(a, b []string) []string {
		for _, x := range b {
			if !slices.ContainsFunc(a, func(y string) bool { return squash(x) == squash(y) }) {
				a = append(a, x)
			}
		}
		return a
	}
	return Names{Same: join(n.Same, o.Same), PartOf: join(n.PartOf, o.PartOf)}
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
