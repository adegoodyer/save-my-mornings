package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// kubeAPI is a Kubernetes API that answers from the same testdata as the kubectl in cluster, a
// page at a time. Its lists leave out each object's kind, as a real one's do.
type kubeAPI struct {
	mu     sync.Mutex
	lists  map[string][]map[string]any // by kind
	maps   map[string]string           // namespace/name to a ConfigMap
	refuse map[string]int              // path to a status
	asked  []string
	auth   []string
	apis   string
	expire int // how many times to say that the rest of a list is gone
}

func newKubeAPI(t *testing.T, files ...string) (*kubeAPI, API) {
	t.Helper()
	k := &kubeAPI{lists: map[string][]map[string]any{}, maps: map[string]string{}, refuse: map[string]int{}, apis: apis}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("testdata/cluster", f))
		if err != nil {
			t.Fatal(err)
		}
		var l struct{ Items []map[string]any }
		if err := json.Unmarshal(b, &l); err != nil {
			t.Fatal(err)
		}
		for _, o := range l.Items {
			kind := o["kind"].(string)
			delete(o, "kind")
			k.lists[kind] = append(k.lists[kind], o)
		}
	}
	srv := httptest.NewServer(k)
	t.Cleanup(srv.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("pod-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
	}
	return k, API{URL: srv.URL, TokenFile: token, Client: srv.Client(), Inside: home, Outside: home, page: 2, Images: &Images{Dir: t.TempDir()}}
}

var listKinds = map[string]string{
	"pods": "Pod", "services": "Service", "nodes": "Node", "ingresses": "Ingress", "networkpolicies": "NetworkPolicy", "ingressroutes": "IngressRoute",
	"ingressroutetcps": "IngressRouteTCP", "middlewares": "Middleware", "ciliumnetworkpolicies": "CiliumNetworkPolicy", "sbomreports": "SbomReport",
}

func (k *kubeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked = append(k.asked, r.Method+" "+r.URL.Path)
	k.auth = append(k.auth, r.Header.Get("Authorization"))
	namesOnly := strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList")
	if ns, name, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/apis/aquasecurity.github.io/v1alpha1/namespaces/"), "/sbomreports/"); ok {
		for _, o := range k.lists["SbomReport"] {
			if m := o["metadata"].(map[string]any); m["namespace"] == ns && m["name"] == name {
				_ = json.NewEncoder(w).Encode(o)
				return
			}
		}
	}
	if code := k.refuse[r.URL.Path]; code != 0 {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"kind":"Status","message":"that is forbidden"}`))
		return
	}
	last := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/namespaces/"); ok {
		data, ok := k.maps[strings.Replace(rest, "/configmaps/", "/", 1)]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = w.Write([]byte(data))
		return
	}
	if r.URL.Path == "/apis" {
		_, _ = w.Write([]byte(k.apis))
		return
	}
	if last == "version" {
		_, _ = w.Write([]byte(`{"gitVersion":"v1.36.7"}`))
		return
	}
	kind, ok := listKinds[last]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if last == "sbomreports" && !namesOnly {
		w.WriteHeader(http.StatusInternalServerError) // far too much to ask for at once
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	from, _ := strconv.Atoi(r.URL.Query().Get("continue"))
	if from > 0 && k.expire > 0 {
		k.expire--
		w.WriteHeader(http.StatusGone)
		return
	}
	all := k.lists[kind]
	to := min(from+limit, len(all))
	next := ""
	if to < len(all) {
		next = strconv.Itoa(to)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": kind + "List", "metadata": map[string]any{"continue": next}, "items": all[from:to]})
}

// From inside, a cluster has the same systems and facts as with kubectl, other than the packages.
func TestTheAPIReadsWhatKubectlDoes(t *testing.T) {
	c, _ := cluster(t, `*" get sbomreports."*) echo '{"items":[]}' ;;`)
	want, err := c.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	k, a := newKubeAPI(t, "core.json", "routes.json")
	k.expire = 1 // once, so it has to start a list again
	got, err := a.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Systems) != len(want.Systems) || len(got.Systems) == 0 {
		t.Fatalf("%d systems, not %d", len(got.Systems), len(want.Systems))
	}
	for _, w := range want.Systems {
		g := system(t, got, nodeName(w.Name))
		w.Name = g.Name
		if strings.Contains(w.Name, ", container ") {
			if len(g.Gaps) != 1 || !strings.Contains(g.Gaps[0], "there's no package list") {
				t.Errorf("%s: its packages weren't read but its gaps are %q", w.Name, g.Gaps)
			}
			g.Gaps = w.Gaps
		}
		g.Collected = w.Collected
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s:\n got %+v\nwant %+v", w.Name, g, w)
		}
	}
	if len(got.Gaps) != 0 {
		t.Errorf("gaps: %q", got.Gaps)
	}
	for i, asked := range k.asked {
		if !strings.HasPrefix(asked, "GET ") || strings.Contains(strings.ToLower(asked), "secret") || k.auth[i] != "Bearer pod-token" {
			t.Errorf("asked %q with %q", asked, k.auth[i])
		}
	}
	later := got
	later.Systems = slices.Clone(got.Systems)
	later.Systems[0].Collected = time.Now().Add(time.Hour)
	if later.Digest() != got.Digest() {
		t.Error("reading it later counts as a change")
	}
	later.Systems = later.Systems[1:]
	if later.Digest() == got.Digest() {
		t.Error("a system that went doesn't count as a change")
	}
}

// A variable's value can be a password, so none of them leave.
func TestTheAPIKeepsValuesOut(t *testing.T) {
	k, a := newKubeAPI(t)
	k.lists["Pod"] = []map[string]any{{
		"metadata": map[string]any{"namespace": "shop", "name": "one"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "acme/shop:2.4", "args": []string{"--password=in-an-argument"},
			"env": []any{map[string]any{"name": "DB", "value": "in-a-variable"}}}}},
		"status": map[string]any{"phase": "Running"},
	}}
	c, err := a.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil || len(c.Systems) == 0 || strings.Contains(string(b), "in-a") {
		t.Errorf("%v: %s", err, b)
	}
}

func TestTheAPISaysWhatItCouldntRead(t *testing.T) {
	pod := func(ns, image string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": "one"}, "status": map[string]any{"phase": "Running"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "one", "image": image}}, "volumes": []any{map[string]any{"configMap": map[string]any{"name": "my-dns"}}}},
		}
	}
	k, a := newKubeAPI(t)
	k.lists["Pod"] = []map[string]any{pod("dns", "coredns/coredns:1.14.7"), pod("gitops", "quay.io/argoproj/argocd:v3.6.7")}
	k.maps["gitops/argocd-cm"] = `{"data":{"statusbadge.enabled":"true"}}`
	k.refuse["/api/v1/namespaces/dns/configmaps/my-dns"] = http.StatusForbidden
	k.refuse["/apis/traefik.io/v1alpha1/ingressroutes"] = http.StatusForbidden
	c, err := a.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	gaps := strings.Join(c.Gaps, "\n")
	for _, w := range []string{"dns: CoreDNS's settings couldn't be read: the Kubernetes API said 403 Forbidden: that is forbidden", "ingressroutes.traefik.io couldn't be read"} {
		if !strings.Contains(gaps, w) {
			t.Errorf("no %q in:\n%s", w, gaps)
		}
	}
	if strings.Contains(gaps, "httproutes") {
		t.Errorf("something the cluster doesn't have is called a gap:\n%s", gaps)
	}
	if got := says(system(t, c, "gitops/one, container one")); !strings.Contains(got, "statusbadge.enabled is true") {
		t.Errorf("Argo CD's settings: %s", got)
	}

	// without the pods there's no telling what runs, so it's an error and not an empty cluster
	k.refuse["/api/v1/pods"] = http.StatusForbidden
	if _, err := a.Read(t.Context()); err == nil || !strings.Contains(err.Error(), "that is forbidden") {
		t.Errorf("got %v", err)
	}
	if _, err := a.list(t.Context(), "secrets"); err == nil {
		t.Error("it can be told to read Secrets")
	}
}

// A private address from inside proves nothing, as some networks give one for a public site.
func TestWhoCanReachANameFromInside(t *testing.T) {
	at := func(a string) Lookup {
		return func(context.Context, string) ([]netip.Addr, error) {
			if a == "" {
				return nil, errors.New("no such host")
			}
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
	}
	const private, public = "192.168.1.10", "203.0.113.7"
	for _, tt := range []struct {
		inside string
		out    Lookup
		want   origin
	}{
		{private, nil, unknownOrigin}, {"", nil, unknownOrigin}, {public, nil, publicOrigin},
		{private, at(public), publicOrigin}, {private, at(private), privateOrigin}, {private, at(""), unknownOrigin},
		{"", at(private), privateOrigin}, {public, at(private), publicOrigin},
	} {
		if got := (API{Inside: at(tt.inside), Outside: tt.out}).who(t.Context(), "shop.example.com"); got != tt.want {
			t.Errorf("inside %q, with one outside %v: got %d, want %d", tt.inside, tt.out != nil, got, tt.want)
		}
	}
	for server, ok := range map[string]bool{"192.0.2.53": true, "192.0.2.53:5353": true, "2001:db8::53": true, "[2001:db8::53]:53": true, "dns.example.com": false, "": false} {
		if _, err := lookupAt(server); (err == nil) != ok {
			t.Errorf("%q: %v", server, err)
		}
	}
}

func TestInClusterNeedsACluster(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := InCluster("", nil); err == nil || !strings.Contains(err.Error(), "isn't a pod") {
		t.Errorf("got %v", fmt.Sprint(err))
	}
}
