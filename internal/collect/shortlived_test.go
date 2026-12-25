package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNamesWithoutTheirMadeUpEndings(t *testing.T) {
	for name, want := range map[string]string{
		"ci-runner-x7k2m":                                   "ci-runner",
		"ci-runner-bcdfg":                                   "ci-runner",
		"nightly-backup-29969490":                           "nightly-backup",
		"build-x7k2m-9qpdz":                                 "build",
		"runner-abc-project-12-concurrent-0-x7k2m9qp":       "runner-abc-project-12-concurrent-0",
		"instance-manager-60b4fa56a944f38b1b3520081b585eda": "instance-manager",
		"3e832679-fc04-4438-9f26-4999d29cd395.e2e.1":        "e2e.1",
		"scan-3e832679-fc04-4438-9f26-4999d29cd395":         "scan",
		"scan-3e832679-fc04-4438-9f26-4999d29cd395-web":     "scan-web",
		"3e832679-fc04-4438-9f26-4999d29cd395":              "3e832679-fc04-4438-9f26-4999d29cd395",
		// people's own names
		"web": "web", "web-v2": "web-v2", "shop-api": "shop-api", "orders-redis": "orders-redis", "gate-https": "gate-https",
		"orders-mssql": "orders-mssql", "db-1": "db-1", "app-20": "app-20", "x7k2m": "x7k2m", "-x7k2m": "-x7k2m",
	} {
		if got := plain(name); got != want {
			t.Errorf("%s: %s, not %s", name, got, want)
		}
	}
}

func TestWhatAPodIsCalled(t *testing.T) {
	for _, c := range []struct {
		pod, kind, owner, label, value string
		want                           string
		short                          bool
	}{
		{pod: "web-6d4b75cb6d-x7k2m", kind: "ReplicaSet", owner: "web-6d4b75cb6d", label: "pod-template-hash", value: "6d4b75cb6d", want: "web"},
		{pod: "web-6d4b75cb6d-x7k2m", kind: "ReplicaSet", owner: "web-6d4b75cb6d", label: "rollouts-pod-template-hash", value: "6d4b75cb6d", want: "web"},
		{pod: "web-3-x7k2m", kind: "ReplicationController", owner: "web-3", label: "deploymentconfig", value: "web", want: "web"},
		{pod: "db-x7k2m-0", kind: "StatefulSet", owner: "db-x7k2m", want: "db-x7k2m"},
		{pod: "kube-proxy-pool-1a2b-x7k2m", kind: "Node", owner: "pool-1a2b-x7k2m", want: "kube-proxy"},
		{pod: "migrate-x7k2m", kind: "Job", owner: "migrate", want: "migrate", short: true},
		{pod: "backup-29969490-x7k2m", kind: "Job", owner: "backup-29969490", want: "backup", short: true},
		{pod: "shop-discovery-7af5ad847p484-tqrhh", kind: "Job", owner: "shop-discovery-7af5ad847p484", want: "shop-discovery", short: true},
		{pod: "a-very-long-name-3a12bsbf-tqrhh", kind: "Job", owner: "a-very-long-name-3a12bsbf", want: "a-very-long-name", short: true},
		{pod: "import-db2024-x7k2m", kind: "Job", owner: "import-db2024", want: "import-db2024", short: true},
		{pod: "app-7af5ad847p484", kind: "Shop", owner: "app-7af5ad847p484", want: "app-7af5ad847p484"},
		{pod: "runner-x7k2m", kind: "EphemeralRunner", owner: "runner-x7k2m", want: "runner", short: true},
		{pod: "orders-1", kind: "Cluster", owner: "orders", want: "orders"},
		{pod: "agent-x7k2m", want: "agent", short: true},
		{pod: "debug", want: "debug"},
	} {
		p := pod{meta: meta{Name: c.pod, Labels: map[string]string{c.label: c.value}}}
		if c.kind != "" {
			p.OwnerReferences = append(p.OwnerReferences, struct{ Kind, Name string }{c.kind, c.owner})
		}
		if got, short := p.called(); got != c.want || short != c.short {
			t.Errorf("%s of %s %s: %s %v, not %s %v", c.pod, c.kind, c.owner, got, short, c.want, c.short)
		}
	}
}

func TestShortLivedSystemsAreRemembered(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	s := &ShortLived{For: 48 * time.Hour, Images: &Images{Dir: dir}, now: func() time.Time { return now }}
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	web := Inventory{Name: "shop/web, container web"}
	runner := Inventory{Name: "ci/runner, container runner", Image: "a", shortLived: true}
	unread := Inventory{Name: "ci/scan, container scan", Gaps: []string{"it's waiting to be scanned"}, shortLived: true}
	look := func(systems ...Inventory) (string, string) {
		c := Cluster{Systems: systems}
		s.Add(&c)
		var names []string
		for _, i := range c.Systems {
			names = append(names, i.Name)
		}
		return strings.Join(names, "; "), c.Digest()
	}

	_, with := look(web, runner)
	names, without := look(web)
	if names != "ci/runner, container runner; shop/web, container web" {
		t.Errorf("between two jobs: %s", names)
	}
	if with != without {
		t.Error("a job that ended counts as news")
	}
	if names, _ := look(runner, web); strings.Count(names, "runner,") != 1 {
		t.Errorf("when the next job runs: %s", names)
	}
	look(web, unread)
	if names, _ := look(web); strings.Contains(names, "scan") {
		t.Errorf("one that was never read is remembered: %s", names)
	}
	// something that's meant to stay is gone as soon as it's removed
	if names, _ := look(); names != runner.Name {
		t.Errorf("after everything stopped: %s", names)
	}
	now = now.Add(47 * time.Hour)
	if names, _ := look(); names != runner.Name {
		t.Errorf("after 47 hours: %s", names)
	}
	if err := os.Remove(filepath.Join(dir, "a.json")); err != nil {
		t.Fatal(err)
	}
	if names, _ := look(); names != "" {
		t.Errorf("without its package list, the report couldn't be made: %s", names)
	}
	now = now.Add(2 * time.Hour)
	look()
	if len(s.seen) != 0 {
		t.Error("it's still remembered after two days")
	}
}

func TestTwoVersionsSideBySide(t *testing.T) {
	const name = "storage/instance-manager, container instance-manager"
	runs := func(image, digest string) Inventory {
		return Inventory{Name: name, runs: RunningImage{Name: image, Digest: digest}}
	}
	for _, c := range []struct {
		systems []Inventory
		want    []string
	}{
		{[]Inventory{runs("docker.io/x/im:v1.9.0", "sha256:aa")}, []string{name}},
		{[]Inventory{runs("docker.io/x/im:v1.9.0", "sha256:aa"), runs("docker.io/x/im:v1.10.0", "sha256:bb")}, []string{name + " (im:v1.9.0)", name}},
		{[]Inventory{runs("x/im:v1.10.0", "sha256:bb"), runs("x/im:v1.9.0", "sha256:aa")}, []string{name, name + " (im:v1.9.0)"}},
		{[]Inventory{runs("im:latest", "sha256:0123456789abcdef"), runs("im:latest", "sha256:ff")}, []string{name + " (im:latest, 0123456789ab)", name}},
		{[]Inventory{{Name: "control plane"}, {Name: "control plane"}}, []string{"control plane", "control plane"}},
	} {
		cluster := Cluster{Systems: c.systems}
		cluster.TellApart()
		for i, s := range cluster.Systems {
			if s.Name != c.want[i] {
				t.Errorf("%s, not %s", s.Name, c.want[i])
			}
		}
	}
}

func TestAJobThatRunsManyImagesKeepsThemAll(t *testing.T) {
	s := &ShortLived{For: 48 * time.Hour}
	build := func(image, digest string) Inventory {
		return Inventory{Name: "ci/runner, container build", shortLived: true, runs: RunningImage{Name: image, Digest: digest}}
	}
	look := func(systems ...Inventory) string {
		c := Cluster{Systems: systems}
		s.Add(&c)
		c.TellApart()
		var names []string
		for _, i := range c.Systems {
			names = append(names, i.Name+"="+i.runs.Digest)
		}
		slices.Sort(names)
		return strings.Join(names, "; ")
	}
	look(build("node:24", "sha256:aa"))
	both := "ci/runner, container build (go:1.27)=sha256:bb; ci/runner, container build=sha256:aa"
	for _, now := range [][]Inventory{{build("go:1.27", "sha256:bb")}, {build("node:24", "sha256:aa")}, {}} { // whichever runs, nothing changes
		if got := look(now...); got != both {
			t.Errorf("%s, not %s", got, both)
		}
	}
	if got, want := look(build("node:24", "sha256:cc")), strings.Replace(both, "aa", "cc", 1); got != want { // the tag moved
		t.Errorf("%s, not %s", got, want)
	}
}
