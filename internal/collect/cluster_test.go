package collect

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cluster is a kubectl that answers from testdata and notes what it was asked.
func cluster(t *testing.T, extra string) (Clusters, string) {
	t.Helper()
	data, err := filepath.Abs("testdata/cluster")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := `#!/bin/sh
echo "$*" >> '` + log + `'
cd '` + data + `'
case "$*" in
` + extra + `
*" get pods,"*) cat core.json ;;
*" get ingressroutes."*) cat routes.json ;;
*" get sbomreports."*) cat reports.json ;;
*" version "*) echo '{"serverVersion":{"gitVersion":"v1.36.7"}}' ;;
*) echo "error: the server doesn't have a resource type" >&2; exit 1 ;;
esac
`
	path := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return Clusters{Command: path, Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
	}}, log
}

func system(t *testing.T, c Cluster, name string) Inventory {
	t.Helper()
	var names []string
	for _, s := range c.Systems {
		if s.Name == name {
			return s
		}
		names = append(names, s.Name)
	}
	t.Fatalf("no system %q in:\n%s", name, strings.Join(names, "\n"))
	return Inventory{}
}

func TestClusterFacts(t *testing.T) {
	k, _ := cluster(t, "")
	c, err := k.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Systems) != 8 || len(c.Gaps) != 0 { // 4 containers and a sidecar, 2 kinds of node, the control plane
		t.Errorf("%d systems, gaps %q", len(c.Systems), c.Gaps)
	}
	for _, tt := range []struct {
		system, pkg string
		want        []string
	}{
		{"shop/shop, container web", "openssl", []string{
			"package: libssl3t64 3.5.4-1 (deb package, on debian 13.2, from source package openssl)",
			"os: debian 13.2, C library libc6 2.41-12, in container image acme/shop:2.4",
			"the container is started with: nginx -g daemon off; --token=[removed]",
			"exposure: routes into the cluster lead to it (2), at a private address, so it can be reached from its own network. A tunnel could still lead to it from the internet",
			"exposure: a LoadBalancer Service leads to it, at a public address",
			"exposure: network policies (1) limit",
		}},
		{"shop/shop, container web", "@sigstore/core", []string{"@sigstore/core 3.0.0 (npm)"}},
		{"shop/shop, container web", "golang.org/x/net", []string{"golang.org/x/net v0.40.0 (golang, in usr/local/bin/app)"}},
		// its own list is missing, but another system runs the same image
		{"test/shop-copy, container main", "openssl", []string{"libssl3t64 3.5.4-1"}},
		{"test/shop-copy, container proxy", "envoy", []string{"envoy 1.35.0", "in container image team/proxy:3, from a private registry"}},
		{"nodes n1, n2", "linux", []string{"linux 6.18.65 (Example OS 1, the kernel that's running)", "Example OS 1, amd64, on 2 nodes"}},
		{"nodes n3", "kubernetes", []string{"kubelet v1.36.7"}},
		{"control plane", "kube-apiserver", []string{"kube-apiserver v1.36.7"}},
	} {
		got := facts(system(t, c, tt.system), tt.pkg)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", tt.system, w, got)
			}
		}
		if strings.Contains(got, "hunter") || strings.Contains(got, "NodePort") || strings.Contains(got, "example.com") || strings.Contains(got, "registry.internal") || strings.Contains(got, "203.0.113") {
			t.Errorf("%s has something it shouldn't:\n%s", tt.system, got)
		}
	}

	var context []string
	for _, f := range system(t, c, "kube-system/agent, container agent").Context {
		context = append(context, f.Text)
	}
	agent := strings.Join(context, "\n")
	for _, w := range []string{"is privileged", "the node's own network", "port 9100 is open on the node's address"} {
		if !strings.Contains(agent, w) {
			t.Errorf("agent: no %q in:\n%s", w, agent)
		}
	}
	db := system(t, c, "data/db, container postgres")
	if len(db.Gaps) != 1 || !strings.Contains(db.Gaps[0], "no package list for image postgres:17") {
		t.Errorf("db: gaps %q", db.Gaps)
	}
	if text := db.Context[len(db.Context)-1].Text; !strings.Contains(text, "any pod in the cluster can connect") {
		t.Errorf("db: %q", text)
	}
}

func TestWhereRoutesComeFrom(t *testing.T) {
	addresses := map[string][]string{
		"home.example.com": {"192.168.1.10"}, "vpn.example.com": {"100.100.1.1"}, "local.example.com": {"fd00::1", "::ffff:10.0.0.1"},
		"www.example.com": {"203.0.113.7"}, "both.example.com": {"10.0.0.1", "2001:db8::1"}, "empty.example.com": {},
	}
	c := Clusters{Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
		found, ok := addresses[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, a := range found {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}}
	for name, tt := range map[string]struct {
		hosts []string
		want  origin
	}{
		"at home": {[]string{"home.example.com"}, privateOrigin}, "on a VPN": {[]string{"vpn.example.com"}, privateOrigin}, "private, both kinds": {[]string{"local.example.com"}, privateOrigin},
		"public": {[]string{"www.example.com"}, publicOrigin}, "public by one address": {[]string{"both.example.com"}, publicOrigin}, "public by one name": {[]string{"home.example.com", "www.example.com", "gone.example.com"}, publicOrigin},
		"no such name": {[]string{"gone.example.com"}, unknownOrigin}, "one of them unknown": {[]string{"gone.example.com", "home.example.com"}, unknownOrigin}, "no address": {[]string{"empty.example.com"}, unknownOrigin}, "any name at all": {nil, unknownOrigin},
	} {
		if got := origins(t.Context(), map[string][]string{"r": tt.hosts}, reach(c.Lookup))["r"]; got != tt.want {
			t.Errorf("%s: got %d, want %d", name, got, tt.want)
		}
	}
	at := map[string]origin{"home": privateOrigin, "www": publicOrigin, "what": unknownOrigin}
	for want, routes := range map[origin][]string{privateOrigin: {"home"}, unknownOrigin: {"home", "what"}, publicOrigin: {"home", "what", "www"}} {
		if got := whereFrom(routes, at); got != want {
			t.Errorf("%v: got %d, want %d", routes, got, want)
		}
	}
}

func TestRouteHosts(t *testing.T) {
	for spec, want := range map[string][]string{
		`{"rules":[{"host":"a.example.com"},{"http":{}}]}`:                                                   {"a.example.com"},
		"{\"routes\":[{\"match\":\"(Host(`a.example.com`) || Host(`b.example.com`)) && PathPrefix(`/`)\"}]}": {"a.example.com", "b.example.com"},
		`{"hostnames":["c.example.com"],"rules":[{"backendRefs":[]}]}`:                                       {"c.example.com"},
		"{\"routes\":[{\"match\":\"PathPrefix(`/`)\"}]}":                                                     nil,
	} {
		if got := routeHosts(object{Spec: []byte(spec)}); !slices.Equal(got, want) {
			t.Errorf("%s: got %q", spec, got)
		}
	}
}

// Fixes are listed by the source package's version. A library can be numbered well above its
// source, which would look as if it had the fix.
func TestSourceVersionOnlyWhenItDiffers(t *testing.T) {
	k, _ := cluster(t, "")
	c, err := k.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	inventories := []Inventory{system(t, c, "shop/shop, container web"), machine(t, "machine-ubuntu.txt").Inventory}
	want := map[string]string{"libssl3t64": "", "libc6": "1:2.40-9", "libdevmapper1.02.1": "2.03.16-3ubuntu3.2"}
	for i, inv := range inventories {
		for _, p := range inv.Packages {
			w, ok := want[p.Name]
			if i == 1 && p.Name == "libc6" {
				w = "" // the machine's is the same
			}
			if ok && p.SourceVersion != w {
				t.Errorf("%s: source version %q, want %q", p.Name, p.SourceVersion, w)
			}
		}
	}
}

// The main program is often missing from an image's package list.
func TestTheImageItselfIsAPackage(t *testing.T) {
	for ref, want := range map[string]string{
		"traefik:v3.8.2":                   "traefik v3.8.2 (container image, named and numbered by whoever built it)",
		"localhost:5000/team/app":          "app (version not known) (container image, named and numbered by whoever built it)",
		"quay.io/x/vault:1.21@sha256:abc":  "vault 1.21 (container image,",
		"registry.k8s.io/pause@sha256:abc": "with no version in its name",
	} {
		if got := itself(ref).describe(""); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", ref, got, want)
		}
	}
	k, _ := cluster(t, "")
	c, err := k.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	// even with no package list at all
	if got := facts(system(t, c, "data/db, container postgres"), "postgres"); !strings.Contains(got, "postgres 17 (container image,") {
		t.Errorf("got:\n%s", got)
	}
}

func TestClusterIsOnlyAskedForWhatItShould(t *testing.T) {
	k, log := cluster(t, "")
	if _, err := k.Read(t.Context(), "example"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(strings.TrimSpace(string(b))) {
		if !strings.HasPrefix(line, "--context example get ") && !strings.HasPrefix(line, "--context example version ") {
			t.Errorf("kubectl was run with %q", line)
		}
		if strings.Contains(strings.ToLower(line), "secret") || strings.Contains(line, "get all") {
			t.Errorf("it asked for Secrets: %q", line)
		}
	}
}

func TestClusterGaps(t *testing.T) {
	k, _ := cluster(t, `*" get sbomreports."*|*" get ciliumnetworkpolicies."*) echo "Error from server (Forbidden): not allowed" >&2; exit 1 ;;`)
	c, err := k.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.Gaps, "\n")
	for _, w := range []string{"packages in images aren't known", "ciliumnetworkpolicies.cilium.io couldn't be read"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in:\n%s", w, got)
		}
	}
	if strings.Contains(got, "httproutes") {
		t.Errorf("something the cluster doesn't have is called a gap:\n%s", got)
	}
}

func TestClusterErrors(t *testing.T) {
	k, _ := cluster(t, `*" get pods,"*) echo "Unable to connect" >&2; exit 1 ;;`)
	if _, err := k.Read(t.Context(), "example"); err == nil || !strings.Contains(err.Error(), "Unable to connect") {
		t.Errorf("got %v", err)
	}
	for _, name := range []string{"", "--kubeconfig=x"} {
		if _, err := k.Read(t.Context(), name); err == nil || !strings.Contains(err.Error(), "isn't a kubeconfig context") {
			t.Errorf("%q: got %v", name, err)
		}
	}
}
