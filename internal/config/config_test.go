package config

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func settings(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The example in the docs has to work and so does the table of settings.
func TestTheDocumentedExample(t *testing.T) {
	b, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindSubmatch(b)
	p, err := Load(settings(t, string(m[1])), "")
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if p.Name != "personal" || len(p.Systems) != 3 || p.Systems[2].Repo != filepath.Join(home, "code/mailer") || p.Get("claude.config_dir") != filepath.Join(home, ".claude") {
		t.Errorf("got %+v", p)
	}
	if p, err := Load(settings(t, string(m[1])), "work"); err != nil || p.Systems[0].Name != "shop" || p.Get("claude.config_dir") != filepath.Join(home, ".claude-work") {
		t.Errorf("work: %+v, %v", p, err)
	}
	section, _, _ := strings.Cut(strings.SplitN(string(b), "\n## Settings\n", 2)[1], "\n## ")
	var documented []string
	for _, row := range regexp.MustCompile("(?m)^\\| `([a-z_.]+)` \\| (?:`([^`]*)`|-) \\|").FindAllStringSubmatch(section, -1) {
		documented = append(documented, row[1]+"="+row[2])
	}
	var real []string
	for _, s := range Settings {
		real = append(real, s.Key+"="+s.Default)
	}
	if !slices.Equal(documented, real) {
		t.Errorf("the docs have\n%q\nbut the settings are\n%q", documented, real)
	}
}

func TestWhereASettingComesFrom(t *testing.T) {
	file := settings(t, "profiles:\n  a: {claude: {model: opus}}\ndefaults: {claude: {model: haiku, parallel: 2, daily_limit: 7}}\n")
	t.Setenv("SMM_CLAUDE_DAILY_LIMIT", "9")
	p, err := Load(file, "")
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string][2]string{
		"claude.model": {"opus", "profile a"}, "claude.parallel": {"2", "defaults"}, "claude.daily_limit": {"9", "SMM_CLAUDE_DAILY_LIMIT"}, "claude.timeout": {"2m", "built in"},
	} {
		i := slices.IndexFunc(p.Values, func(v Value) bool { return v.Key == key })
		if v := p.Values[i]; v.Value != want[0] || v.From != want[1] {
			t.Errorf("%s: got %q from %q", key, v.Value, v.From)
		}
	}
	if p.Int("claude.parallel") != 2 || p.Lasting("claude.timeout") != 2*time.Minute || p.Lasting("keep.runs") != 90*24*time.Hour {
		t.Errorf("got %+v", p.Values)
	}
	t.Setenv("SMM_CLAUDE_DAILY_LIMIT", "none")
	if p, err := Load(file, ""); err != nil || p.Int("claude.daily_limit") != 0 {
		t.Errorf("none: %v", err)
	}
	t.Setenv("SMM_CLAUDE_DAILY_LIMIT", "lots")
	if _, err := Load(file, ""); err == nil || !strings.Contains(err.Error(), "from SMM_CLAUDE_DAILY_LIMIT") {
		t.Errorf("got %v", err)
	}
	p, err = Load(filepath.Join(t.TempDir(), "none.yaml"), "")
	if err == nil || p.Name != "default" {
		t.Setenv("SMM_CLAUDE_DAILY_LIMIT", "9")
		if p, err = Load(filepath.Join(t.TempDir(), "none.yaml"), ""); err != nil || p.Name != "default" || p.Get("claude.model") != "sonnet" {
			t.Errorf("with no file: %+v, %v", p, err)
		}
	}
}

func TestDefaultsAreValid(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Settings {
		if err := s.Check(s.Default); err != nil || seen[s.Key] || s.Help == "" {
			t.Errorf("%s: %v", s.Key, err)
		}
		seen[s.Key] = true
	}
}

func TestMistakesAreErrors(t *testing.T) {
	for _, tt := range []struct{ name, text, profile, want string }{
		{"a misspelt group", "profiles:\n  a: {cluade: {model: opus}}\n", "", "Did you mean claude.model?"},
		{"a misspelt setting", "profiles:\n  a: {claude: {paralel: 3}}\n", "", "in profile a: claude.paralel isn't a setting. Did you mean claude.parallel?"},
		{"nothing like a setting", "defaults: {colour: {theme: dark}}\nprofiles: {a: {}}\n", "", "in defaults: colour.theme isn't a setting. To see them all"},
		{"misspelt systems", "profiles:\n  a: {sytems: []}\n", "", "sytems isn't a setting. Did you mean systems?"},
		{"misspelt at the top", "profile: {a: {}}\n", "", "profile"},
		{"no such profile", "profiles: {a: {}}\n", "b", "It has a"},
		{"which profile", "profiles: {a: {}, b: {}}\n", "", "default_profile"},
		{"a profile that's a path", "profiles: {../x: {}}\n", "", "can't be a profile's name"},
		{"two kinds at once", "profiles: {a: {systems: [{name: x, image: y, repo: z}]}}\n", "", "one of"},
		{"no kind", "profiles: {a: {systems: [{name: x}]}}\n", "", "one of"},
		{"the same name twice", "profiles: {a: {systems: [{name: x, image: y}, {name: x, image: z}]}}\n", "", "two systems called x"},
		{"systems in defaults", "defaults: {systems: [{name: x, image: y}]}\nprofiles: {a: {}}\n", "", "belong to a profile"},
		{"too many at once", "profiles: {a: {claude: {parallel: 99}}}\n", "", "from 1 to 16"},
		{"no time to answer", "profiles: {a: {claude: {timeout: 1s}}}\n", "", "at least 10s"},
		{"not a time", "profiles: {a: {keep: {runs: forever}}}\n", "", "such as 7d"},
	} {
		if _, err := Load(settings(t, tt.text), tt.profile); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v", tt.name, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none.yaml"), "work"); err == nil {
		t.Error("took a profile from a file that isn't there")
	}
}

const commented = `# my systems
default_profile: home # the usual one

profiles:
  home:
    claude: { model: opus } # worth it
    systems:
      - { name: web, machine: web1 } # in the cupboard
`

func TestEditKeepsTheRest(t *testing.T) {
	file := settings(t, commented)
	for _, err := range []error{
		Set(file, "home", "claude.parallel", "3"),
		Set(file, "", "keep.runs", "30d"),
		Add(file, "home", System{Name: "lab", Cluster: "admin@lab"}),
		Add(file, "work", System{Name: "shop", Image: "acme/shop:1"}),
		Set(file, "home", "claude.model", "haiku"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# my systems\n", "# the usual one", "# worth it", "# in the cupboard", "{name: lab, cluster: admin@lab}"} {
		if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(string(b), "{ ", "{"), " }", "}"), want) {
			t.Errorf("no %q in:\n%s", want, b)
		}
	}
	p, err := Load(file, "")
	if err != nil || len(p.Systems) != 2 || p.Get("claude.model") != "haiku" || p.Get("claude.parallel") != "3" || p.Get("keep.runs") != "30d" {
		t.Errorf("got %+v, %v", p, err)
	}
	if p, err := Load(file, "work"); err != nil || len(p.Systems) != 1 || p.Get("claude.model") != "sonnet" {
		t.Errorf("work: %+v, %v", p, err)
	}

	for _, err := range []error{Remove(file, "home", "web"), Set(file, "home", "claude.model", ""), Set(file, "home", "claude.parallel", "")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if p, err := Load(file, ""); err != nil || len(p.Systems) != 1 || p.Get("claude.model") != "sonnet" {
		t.Errorf("after taking some out: %+v, %v", p, err)
	}
}

func TestABadEditChangesNothing(t *testing.T) {
	file := settings(t, commented)
	for name, err := range map[string]error{
		"a value":      Set(file, "home", "claude.parallel", "lots"),
		"a setting":    Set(file, "home", "claude.modle", "opus"),
		"a profile":    Set(file, "work", "claude.model", "opus"),
		"a name twice": Add(file, "home", System{Name: "web", Image: "x:1"}),
		"no kind":      Add(file, "home", System{Name: "x"}),
		"its own name": Add(file, "../x", System{Name: "x", Image: "x:1"}),
		"not a system": Remove(file, "home", "shop"),
	} {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if b, _ := os.ReadFile(file); string(b) != commented {
		t.Errorf("it now has:\n%s", b)
	}
}

func TestALinkedFileStaysLinked(t *testing.T) {
	file := settings(t, commented)
	link := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := Set(link, "home", "claude.parallel", "3"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is now %v, %v", info.Mode(), err)
	}
	if p, err := Load(file, ""); err != nil || p.Get("claude.parallel") != "3" {
		t.Errorf("got %v", err)
	}
}

func TestPick(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("app", 0o700); err != nil {
		t.Fatal(err)
	}
	p := Profile{Name: "a", Systems: []System{{Name: "lab", Cluster: "admin@lab"}, {Name: "app", Image: "acme/app:1"}}}
	got, err := p.Pick([]string{"lab", "app", "./app", "local", "ssh:web1", "k8s:other", "nginx:1.29", "ghcr.io/a/b"})
	want := []System{{Name: "lab", Cluster: "admin@lab"}, {Name: "app", Image: "acme/app:1"}, {Name: "./app", Repo: "./app"}, {Name: "this machine", Machine: "local"},
		{Name: "web1", Machine: "web1"}, {Name: "other", Cluster: "other"}, {Name: "nginx:1.29", Image: "nginx:1.29"}, {Name: "ghcr.io/a/b", Image: "ghcr.io/a/b"}}
	if err != nil || len(got) != len(want) {
		t.Fatalf("got %+v, %v", got, err)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %+v, want %+v", got[i], want[i])
		}
	}
	if all, _ := p.Pick(nil); len(all) != 2 {
		t.Errorf("with nothing typed: %+v", all)
	}
	for _, a := range []string{"shop", "./gone", "/gone/too"} {
		if _, err := p.Pick([]string{a}); err == nil {
			t.Errorf("took %q", a)
		}
	}
}

func TestSources(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte("profiles:\n  home:\n    # mine\n    systems:\n      - { name: web, machine: web }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sources := func() []Source {
		t.Helper()
		p, err := Load(file, "home")
		must(err)
		return p.Sources
	}
	must(Follow(file, "home", Source{GitHub: "argoproj/argo-cd", For: []string{"argocd", "quay.io/argoproj/argocd"}}, Source{GitHub: "acme/shop", Off: true}))
	if got := sources(); len(got) != 2 || !slices.Equal(got[0].For, []string{"argocd", "quay.io/argoproj/argocd"}) || got[0].Off || !got[1].Off {
		t.Errorf("got %+v", got)
	}
	must(Follow(file, "home", Source{GitHub: "Acme/Shop", For: []string{"shop"}})) // the same one, so it's replaced and on again
	if got := sources(); len(got) != 2 || got[1].Off || got[1].GitHub != "Acme/Shop" {
		t.Errorf("got %+v", got)
	}
	must(Unfollow(file, "home", "acme/shop"))
	must(Unfollow(file, "home", "argoproj/argo-cd"))
	b, err := os.ReadFile(file)
	must(err)
	if s := string(b); strings.Contains(s, "sources") || !strings.Contains(s, "# mine") {
		t.Errorf("the file is:\n%s", s)
	}
	if err := Unfollow(file, "home", "acme/shop"); err == nil || !strings.Contains(err.Error(), "doesn't follow acme/shop") {
		t.Errorf("got %v", err)
	}
	for _, bad := range []string{"", "shop", "https://github.com/acme/shop", "acme/shop/x"} {
		if err := Follow(file, "home", Source{GitHub: bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for text, want := range map[string]string{
		"profiles: {home: {sources: [{github: a/b}, {github: A/B}]}}": "twice",
		"profiles: {home: {sources: [{github: a}]}}":                  "isn't a project",
		"profiles: {home: {sources: [{githob: a/b}]}}":                "githob",
		"profiles: {home: {}}\ndefaults: {sources: [{github: a/b}]}":  "belong to a profile",
	} {
		must(os.WriteFile(file, []byte(text), 0o600))
		if _, err := Load(file, "home"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestPrefixes(t *testing.T) {
	got, err := Prefixes("10.0.0.0/8, 192.168.1.5 ,2001:db8::/32")
	if err != nil || len(got) != 3 || got[1].String() != "192.168.1.5/32" {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := Prefixes("none"); err != nil || got != nil {
		t.Errorf("none: %v, %v", got, err)
	}
	if _, err := Prefixes("10.0.0.0/8, proxy.local"); err == nil {
		t.Error("a name isn't an address")
	}
}

// A wrong heartbeat address mustn't stop smm from reading its settings: the server raises it.
func TestAWrongHeartbeatAddressStillLoads(t *testing.T) {
	t.Setenv("SMM_HEARTBEAT_URL", "Initializing HCP Terraform...\nnull")
	p, err := Load(filepath.Join(t.TempDir(), "none.yaml"), "")
	if err != nil || !strings.HasPrefix(p.Get("heartbeat.url"), "Initializing") {
		t.Errorf("got %v", err)
	}
}
