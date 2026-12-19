package config

import (
	"os"
	"path/filepath"
	"regexp"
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

// The example in the docs has to work.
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
	if p.Name != "personal" || len(p.Systems) != 3 || p.Systems[2].Repo != filepath.Join(home, "code/mailer") || p.Claude.ConfigDir != filepath.Join(home, ".claude") {
		t.Errorf("got %+v", p)
	}
	if p, err := Load(settings(t, string(m[1])), "work"); err != nil || p.Systems[0].Name != "shop" || p.Claude.ConfigDir != filepath.Join(home, ".claude-work") {
		t.Errorf("work: %+v, %v", p, err)
	}
}

func TestWhereASettingComesFrom(t *testing.T) {
	p, err := Load(settings(t, "profiles:\n  a: {claude: {model: opus}}\ndefaults: {claude: {model: haiku, parallel: 2}}\n"), "")
	if err != nil || p.Claude.Model != "opus" || p.Claude.Parallel != 2 || p.Claude.Timeout != 2*time.Minute {
		t.Errorf("got %+v, %v", p, err)
	}
	p, err = Load(filepath.Join(t.TempDir(), "none.yaml"), "")
	if err != nil || p.Name != "default" || p.Claude.Model != "sonnet" {
		t.Errorf("with no file: %+v, %v", p, err)
	}
}

func TestMistakesAreErrors(t *testing.T) {
	for _, tt := range []struct{ name, text, profile, want string }{
		{"misspelt", "profiles:\n  a: {sytems: []}\n", "", "sytems"},
		{"no such profile", "profiles: {a: {}}\n", "b", "It has a"},
		{"which profile", "profiles: {a: {}, b: {}}\n", "", "default_profile"},
		{"two kinds at once", "profiles: {a: {systems: [{name: x, image: y, repo: z}]}}\n", "", "one of"},
		{"no kind", "profiles: {a: {systems: [{name: x}]}}\n", "", "one of"},
		{"the same name twice", "profiles: {a: {systems: [{name: x, image: y}, {name: x, image: z}]}}\n", "", "of its own"},
		{"too many at once", "profiles: {a: {claude: {parallel: 99}}}\n", "", "1 to 16"},
		{"no time to answer", "profiles: {a: {claude: {timeout: 1s}}}\n", "", "too short"},
	} {
		if _, err := Load(settings(t, tt.text), tt.profile); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v", tt.name, err)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none.yaml"), "work"); err == nil {
		t.Error("took a profile from a file that isn't there")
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
