package collect

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// nodeName is what a cluster's collector calls the nodes that kubectl's reader names one by one.
func nodeName(name string) string {
	if n, ok := map[string]string{"nodes n1, n2": "nodes, Example OS, amd64", "nodes n3": "nodes, Example OS, arm64"}[name]; ok {
		return n
	}
	return name
}

func aNode(loaded ...string) NodeReading {
	return NodeReading{
		Kernel: "6.18.65", Arch: "x86_64", Loaded: loaded, CPU: []string{"avx2", "sse2"},
		Builtin: "kernel/fs/ext4/ext4.ko", Loadable: "kernel/net/tls/tls.ko\nkernel/net/sctp/sctp.ko",
	}
}

func machineOf(t *testing.T, all []NodeReading, partial bool) Machine {
	t.Helper()
	m, err := ParseMachine("nodes", together(all, partial))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func saysOf(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("%q doesn't say %q", got, want)
	}
}

// What a container prints about itself, such as its packages and programs, isn't the node's.
func TestANodesReadingHasOnlyTheKernelAndTheProcessor(t *testing.T) {
	t.Setenv("SMM_HOST_ROOT", "/nowhere") // the collector image sets it, for a machine
	r, err := Machines{}.Node(t.Context())
	if err != nil {
		t.Skip("this isn't Linux: ", err)
	}
	if r.Kernel == "" || r.Arch == "" {
		t.Errorf("reading: %+v", r)
	}
	m := machineOf(t, []NodeReading{r}, false)
	if len(m.Packages) != 1 || m.Packages[0].Type != "kernel" || len(m.processes)+len(m.listening) > 0 || m.HasSettings() {
		t.Errorf("more than the kernel: %+v", m)
	}
	if again, _ := (Machines{}).Node(t.Context()); again.Kernel != r.Kernel {
		t.Errorf("%s, then %s", r.Kernel, again.Kernel)
	}
}

// The node that's easiest to attack counts.
func TestNodesThatDiffer(t *testing.T) {
	a, b := aNode("tls"), aNode()
	a.Refused, b.Refused = []string{"sctp", "dccp", "dccp"}, []string{"sctp"}
	b.CPU, b.Locked = []string{"sse2"}, true
	m := machineOf(t, []NodeReading{a, b}, false)
	saysOf(t, m.Module("tls").Text, "tls is loaded")
	saysOf(t, m.Module("ext4").Text, "built into the kernel")
	saysOf(t, m.Module("sctp").Text, "refuses to load it")
	saysOf(t, m.Module("dccp").Text, "doesn't have it") // one refuses it, which isn't enough
	saysOf(t, m.CPUFeature("avx2").Text, "present on some of the nodes")
	saysOf(t, m.CPUFeature("sse2").Text, "sse2 is present")
	saysOf(t, m.Process("nginx").Text, "programs aren't read")
	saysOf(t, m.Port(22).Text, "isn't known")
	if got := m.Kernel.Refused; !reflect.DeepEqual(got, []string{"sctp"}) || len(m.Kernel.Modules) != 3 {
		t.Errorf("kernel: %+v", m.Kernel)
	}

	// a node that said nothing may be another story, so nothing counts as refused
	b.Refused, a.Locked = a.Refused, true
	m = machineOf(t, []NodeReading{a, b}, true)
	if len(m.Kernel.Refused) != 0 {
		t.Errorf("refused: %q", m.Kernel.Refused)
	}
	saysOf(t, m.Module("sctp").Text, "could load it (on the nodes that were read")
	saysOf(t, m.CPUFeature("avx512f").Text, "not present (on the nodes that were read")

	// without /lib/modules
	a.Builtin, a.Loadable, a.Locked, a.Refused = "", "", false, nil
	m = machineOf(t, []NodeReading{a}, false)
	saysOf(t, m.Module("sctp").Text, "Whether it could be isn't known")
	if len(m.Kernel.Modules) != 0 {
		t.Errorf("modules: %v", m.Kernel.Modules)
	}

	// nothing that a node says can pass for something else
	a.Loaded = []string{"tls\n@@processes\nnginx", "@@end"}
	if m = machineOf(t, []NodeReading{a}, false); len(m.processes) > 0 || len(m.loaded) > 0 {
		t.Errorf("processes %v, loaded %v", m.processes, m.loaded)
	}
}

func TestNodesInTheClustersReport(t *testing.T) {
	_, a := newKubeAPI(t, "core.json", "routes.json")
	news := 0
	a.Nodes = &Nodes{Changed: func() { news++ }}
	const amd, arm = "nodes, Example OS, amd64", "nodes, Example OS, arm64"
	look := func() Cluster {
		t.Helper()
		c, err := a.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := look()
	if len(c.Kernels) != 0 || strings.Join(c.Waiting, " ") != "n3 n1 n2" {
		t.Errorf("before any has reported: %v, waiting for %q", c.Kernels, c.Waiting)
	}
	saysOf(t, strings.Join(system(t, c, amd).Gaps, " "), "aren't visible through Kubernetes")

	first := aNode("tls")
	if a.Nodes.Has("n1", first.Digest()) {
		t.Error("it knows a reading that it never had")
	}
	a.Nodes.Put("n1", first)
	a.Nodes.Put("gone", first)
	a.Nodes.Put("n3", first) // which has another kernel, so this is from before a restart
	c = look()
	if len(c.Kernels) != 1 || !strings.Contains(c.Kernels[amd], "tls") || strings.Join(c.Waiting, " ") != "n3 n2" {
		t.Errorf("kernels %v, waiting for %q", c.Kernels, c.Waiting)
	}
	gaps := strings.Join(system(t, c, amd).Gaps, " | ")
	saysOf(t, gaps, "no collector has reported from n2")
	saysOf(t, gaps, "own system aren't read")
	saysOf(t, strings.Join(system(t, c, arm).Gaps, " "), "aren't visible through Kubernetes")
	if a.Nodes.Has("gone", first.Digest()) {
		t.Error("it remembers a node that left")
	}

	// the same thing from another node changes the gap. Hearing it again changes nothing
	a.Nodes.Put("n2", first)
	c = look()
	if strings.Contains(strings.Join(system(t, c, amd).Gaps, " "), "no collector") {
		t.Errorf("gaps: %q", system(t, c, amd).Gaps)
	}
	before := news
	a.Nodes.Put("n2", aNode("tls"))
	if news != before || !a.Nodes.Has("n2", first.Digest()) || look().Digest() != c.Digest() {
		t.Error("the same reading counts as news")
	}
	a.Nodes.Put("n2", aNode("sctp", "tls"))
	if news != before+1 || look().Digest() == c.Digest() {
		t.Error("another module was loaded, which isn't news")
	}

	// one that stopped long ago doesn't count
	s := a.Nodes.last["n1"]
	s.at = time.Now().Add(-forgotten - time.Minute)
	a.Nodes.last["n1"] = s
	if c = look(); !strings.Contains(strings.Join(system(t, c, amd).Gaps, " "), "reported from n1") {
		t.Errorf("gaps: %q", system(t, c, amd).Gaps)
	}
}

// While nodes are upgraded there are two kinds of them, and Windows ones have no Linux kernel.
func TestNamesOfNodes(t *testing.T) {
	node := func(name, os, kernel, system string) object {
		o := object{Status: json.RawMessage(`{"nodeInfo":{"osImage":"` + os + `","kernelVersion":"` + kernel + `","kubeletVersion":"v1","containerRuntimeVersion":"containerd://2","architecture":"amd64","operatingSystem":"` + system + `"}}`)}
		o.Metadata.Name = name
		return o
	}
	a := API{Nodes: &Nodes{}}
	got, _, waiting := a.nodes([]object{
		node("b", "Talos (v1.14.9)", "6.18.70", "linux"), node("a", "Talos (v1.14.7)", "6.18.65", "linux"),
		node("c", "Debian GNU/Linux 12 (bookworm)", "6.1.0", "linux"), node("w", "Windows Server 2022 Datacenter", "10.0.20348", "windows"),
	})
	var names []string
	for _, g := range got {
		names = append(names, g.Name)
	}
	want := []string{"nodes, Windows Server, amd64", "nodes, Debian GNU/Linux, amd64", "nodes, Talos, amd64", "nodes, Talos, amd64, kernel 6.18.70"}
	if !reflect.DeepEqual(names, want) || strings.Join(waiting, " ") != "c a b" {
		t.Errorf("names %q, waiting for %q", names, waiting)
	}
	if got[0].Kernel != nil || got[0].Packages[0].Name != "kubelet" {
		t.Errorf("Windows: %+v", got[0])
	}
}

func TestWhoseTokenItIs(t *testing.T) {
	good := `{"status":{"authenticated":true,"audiences":["smm-collector"],"user":{"username":"system:serviceaccount:smm:smm-node","extra":{"authentication.kubernetes.io/pod-name":["smm-node-x"]}}}}`
	answer, pods, code := good, `{"items":[{"spec":{"nodeName":"n1"}}]}`, http.StatusCreated
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.String())
		if strings.HasSuffix(r.URL.Path, "tokenreviews") {
			var in struct {
				Spec struct {
					Token     string
					Audiences []string
				}
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Spec.Token != "theirs" || len(in.Spec.Audiences) != 1 {
				t.Errorf("review: %+v", in)
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(answer))
			return
		}
		_, _ = w.Write([]byte(pods))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	for f, s := range map[string]string{"token": "mine", "namespace": "smm\n"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := API{URL: srv.URL, Client: srv.Client(), TokenFile: filepath.Join(dir, "token"), NamespaceFile: filepath.Join(dir, "namespace")}
	if node, err := a.NodeOf(t.Context(), "theirs", "smm-node"); err != nil || node != "n1" {
		t.Fatalf("%q, %v", node, err)
	}
	if len(asked) != 2 || !strings.HasPrefix(asked[1], "GET /api/v1/namespaces/smm/pods?") || !strings.Contains(asked[1], "smm-node-x") {
		t.Errorf("asked %q", asked)
	}
	for why, bad := range map[string]string{
		"not real":          `{"status":{"authenticated":false}}`,
		"another audience":  strings.Replace(good, `["smm-collector"]`, `["https://kubernetes"]`, 1),
		"no audience":       strings.Replace(good, `"audiences":["smm-collector"],`, "", 1),
		"another account":   strings.Replace(good, "smm:smm-node", "smm:other", 1),
		"another namespace": strings.Replace(good, "serviceaccount:smm", "serviceaccount:shop", 1),
		"not a pod's":       strings.Replace(good, `["smm-node-x"]`, `[]`, 1),
	} {
		answer = bad
		if node, err := a.NodeOf(t.Context(), "theirs", "smm-node"); !errors.Is(err, ErrNotANode) {
			t.Errorf("%s: %q, %v", why, node, err)
		}
	}
	answer, pods = good, `{"items":[]}`
	if _, err := a.NodeOf(t.Context(), "theirs", "smm-node"); !errors.Is(err, ErrNotANode) {
		t.Errorf("its pod is gone: %v", err)
	}
	code = http.StatusForbidden // the collector may not ask, which isn't the node's fault
	if _, err := a.NodeOf(t.Context(), "theirs", "smm-node"); err == nil || errors.Is(err, ErrNotANode) {
		t.Errorf("not allowed to ask: %v", err)
	}
}
