package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// NodeReading is what a container without extra rights can see of the cluster node it runs on.
type NodeReading struct {
	Kernel, Arch string
	Loaded       []string // modules
	Refused      []string // modules that the kernel won't load
	Locked       bool     // it won't load any more at all
	CPU          []string // features
	// Builtin and Loadable are the paths of the modules that the kernel has. They're empty unless
	// the node's /lib/modules is mounted.
	Builtin, Loadable string
}

// Digest is the same for the same reading.
func (r NodeReading) Digest() string {
	h := sha256.New()
	_ = json.NewEncoder(h).Encode(r)
	return hex.EncodeToString(h.Sum(nil))
}

// Node reads the node that this container runs on. The machine script also reads packages, programs
// and settings, but those are the container's own here, so they're left out.
func (m Machines) Node(ctx context.Context) (NodeReading, error) {
	out, err := run(exec.CommandContext(ctx, "sh", "-s"), "this node")
	if err != nil {
		return NodeReading{}, err
	}
	s, err := parseMachine("this node", out)
	if err != nil {
		return NodeReading{}, err
	}
	sections := sectionsOf(out)
	return NodeReading{
		Kernel: s.kernel, Arch: s.arch, Loaded: inOrder(s.loaded), Refused: inOrder(s.refused), Locked: s.locked, CPU: inOrder(s.cpu),
		Builtin: strings.Join(sections["builtin"], "\n"), Loadable: strings.Join(sections["loadable"], "\n"),
	}, nil
}

func inOrder(s map[string]bool) []string { return slices.Sorted(maps.Keys(s)) }

// together is what's true of a group of nodes with the same system and kernel, as the machine script
// would print it. Where they differ, the one that's easiest to attack counts: a module is loaded if any of
// them has it loaded and refused only if they all refuse it. With partial, other nodes of the group haven't
// been heard from, so nothing counts as refused.
func together(all []NodeReading, partial bool) string {
	loaded, refused, cpu := map[string]int{}, map[string]int{}, map[string]int{}
	builtin, loadable := map[string]bool{}, map[string]bool{}
	locked := 0
	lists := map[string]bool{}
	add := func(to map[string]bool, list string) {
		if lists[list] {
			return // nodes with the same kernel nearly always have the same ones
		}
		lists[list] = true
		for l := range strings.SplitSeq(list, "\n") {
			to[l] = true
		}
	}
	for _, r := range all {
		for to, from := range map[*map[string]int][]string{&loaded: r.Loaded, &refused: r.Refused, &cpu: r.CPU} {
			for n := range set(from) { // once each, so that no node counts as two
				(*to)[n]++
			}
		}
		if r.Locked {
			locked++
		}
		add(builtin, r.Builtin)
		add(loadable, r.Loadable)
	}
	some := func(m map[string]int, all int) []string { // those that at least this many have
		return slices.Sorted(func(yield func(string) bool) {
			for n, c := range m {
				if c >= all && !yield(n) {
					return
				}
			}
		})
	}
	every := some(cpu, len(all))
	var b strings.Builder
	section := func(name string, lines ...string) {
		fmt.Fprintf(&b, "@@%s\n", name)
		for _, l := range lines {
			if !strings.Contains(l, "@@") && !strings.Contains(l, "\n") { // nothing a node says can start a section
				fmt.Fprintln(&b, l)
			}
		}
	}
	section("node")
	if partial {
		section("partial")
	}
	section("kernel", "Linux", all[0].Kernel, all[0].Arch)
	section("loaded", some(loaded, 1)...)
	section("builtin", inOrder(builtin)...)
	section("loadable", inOrder(loadable)...)
	var refuses []string
	if !partial {
		refuses = append(refuses, "module_blacklist="+strings.Join(some(refused, len(all)), ","))
	}
	if !partial && locked == len(all) {
		refuses = append(refuses, "modules_disabled=1")
	}
	section("refused", refuses...)
	section("cpu", "flags: "+strings.Join(every, " "))
	section("cpusome", slices.DeleteFunc(some(cpu, 1), func(n string) bool { return slices.Contains(every, n) })...)
	section("end")
	return b.String()
}

// Nodes keeps what each node's collector said last. They tell the cluster's collector, which adds it to
// its own report.
type Nodes struct {
	Changed func() // called when a reading is new

	mu    sync.Mutex
	last  map[string]said
	lists map[string]string // each list of modules once, as all nodes with a kernel have the same
}

type said struct {
	NodeReading
	digest string
	at     time.Time
}

// forgotten is how long a reading counts after its node was last heard from. The node itself may be
// fine, with only its collector gone.
const forgotten = 24 * time.Hour

// Has notes that a node is there and reports whether its reading is already known.
func (n *Nodes) Has(node, digest string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.last[node]
	if !ok || s.digest != digest {
		return false
	}
	s.at = time.Now()
	n.last[node] = s
	return true
}

// Put keeps a node's reading.
func (n *Nodes) Put(node string, r NodeReading) {
	d := r.Digest()
	n.mu.Lock()
	if n.last == nil {
		n.last, n.lists = map[string]said{}, map[string]string{}
	}
	for _, l := range []*string{&r.Builtin, &r.Loadable} {
		if _, ok := n.lists[*l]; !ok {
			n.lists[*l] = *l
		}
		*l = n.lists[*l]
	}
	news := n.last[node].digest != d
	n.last[node] = said{r, d, time.Now()}
	n.mu.Unlock()
	if news && n.Changed != nil {
		n.Changed()
	}
}

// of gives a node's reading, if it's about the kernel that Kubernetes says is running there. It isn't
// when the node was restarted since or when its containers run in small virtual machines of their own.
func (n *Nodes) of(node, kernel string) (NodeReading, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.last[node]
	return s.NodeReading, ok && s.Kernel == kernel && time.Since(s.at) < forgotten
}

// keep drops nodes that have left the cluster.
func (n *Nodes) keep(there map[string]bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	maps.DeleteFunc(n.last, func(node string, _ said) bool { return !there[node] })
	used := map[string]bool{}
	for _, s := range n.last {
		used[s.Builtin], used[s.Loadable] = true, true
	}
	maps.DeleteFunc(n.lists, func(l, _ string) bool { return !used[l] })
}

// nodeGroup are nodes that run the same software.
type nodeGroup struct {
	nodeInfo
	names []string
}

type nodeInfo struct{ KernelVersion, OsImage, KubeletVersion, ContainerRuntimeVersion, Architecture, OperatingSystem string }

func nodeGroups(nodes []object) []nodeGroup {
	var out []nodeGroup
	for _, n := range nodes {
		var s struct{ NodeInfo nodeInfo }
		if json.Unmarshal(n.Status, &s) != nil {
			continue
		}
		i := slices.IndexFunc(out, func(g nodeGroup) bool { return g.nodeInfo == s.NodeInfo })
		if i < 0 {
			i, out = len(out), append(out, nodeGroup{nodeInfo: s.NodeInfo})
		}
		out[i].names = append(out[i].names, n.Metadata.Name)
	}
	return out
}

func (g nodeGroup) windows() bool { return strings.EqualFold(g.OperatingSystem, "windows") }

var distroVersion = strings.NewReplacer("(", " ", ")", " ")

// family is the group's system without its version, so that it stays the same after an upgrade.
func (g nodeGroup) family() string {
	var words []string
	for _, w := range strings.Fields(distroVersion.Replace(g.OsImage)) {
		if strings.ContainsAny(w, "0123456789") {
			break
		}
		words = append(words, w)
	}
	return cmp.Or(strings.Join(words, " "), "unknown system") + ", " + g.Architecture
}

// nodes gives one system for each kind of node, with the kernel's text for those whose collectors have
// reported. Its name doesn't have the nodes' names in it: a cluster that adds and removes nodes by
// itself would seem to have a new system each time, with every problem in it new again.
func (a API) nodes(objects []object) (out []Inventory, kernels map[string]string, waiting []string) {
	groups := nodeGroups(objects)
	// while nodes are being upgraded, the ones that are still to come keep the name
	slices.SortStableFunc(groups, func(x, y nodeGroup) int {
		return cmp.Or(cmp.Compare(x.KernelVersion, y.KernelVersion), cmp.Compare(x.KubeletVersion, y.KubeletVersion), cmp.Compare(x.OsImage, y.OsImage), cmp.Compare(x.ContainerRuntimeVersion, y.ContainerRuntimeVersion))
	})
	there, taken := map[string]bool{}, map[string]bool{}
	kernels = map[string]string{}
	for _, g := range groups {
		inv := g.inventory()
		inv.Name = "nodes, " + g.family()
		for _, more := range []string{"kernel " + g.KernelVersion, "kubelet " + g.KubeletVersion, g.OsImage, g.ContainerRuntimeVersion} {
			if taken[inv.Name] {
				inv.Name += ", " + more
			}
		}
		taken[inv.Name] = true
		var read []NodeReading
		var silent []string
		for _, name := range g.names {
			there[name] = true
			if a.Nodes == nil || g.windows() {
				continue
			}
			if r, ok := a.Nodes.of(name, g.KernelVersion); ok {
				read = append(read, r)
			} else {
				silent = append(silent, name)
			}
		}
		waiting = append(waiting, silent...)
		if len(read) > 0 {
			kernels[inv.Name] = together(read, len(silent) > 0)
			inv.Gaps = []string{"the packages of the nodes' own system aren't read"}
			if !slices.ContainsFunc(read, func(r NodeReading) bool { return r.Loadable != "" }) {
				inv.Gaps = append(inv.Gaps, "the kernel's list of modules couldn't be read, so only loaded ones are known. The nodes' /lib/modules isn't mounted")
			}
			if len(silent) > 0 {
				inv.Gaps = append(inv.Gaps, "no collector has reported from "+few(silent)+", so what's said about the kernel comes from the others")
			}
		}
		out = append(out, inv)
	}
	if a.Nodes != nil {
		a.Nodes.keep(there)
	}
	return out, kernels, waiting
}

// few names some of many.
func few(names []string) string {
	names = slices.Sorted(slices.Values(names))
	if len(names) > 3 {
		return fmt.Sprintf("%s and %d more nodes", strings.Join(names[:3], ", "), len(names)-3)
	}
	return strings.Join(names, ", ")
}

func (g nodeGroup) inventory() Inventory {
	engine, version, _ := strings.Cut(g.ContainerRuntimeVersion, "://")
	inv := Inventory{
		Collected: time.Now(), OS: g.OsImage,
		Packages: []Package{
			{Name: "linux", Version: g.KernelVersion, Type: "kernel", Note: "the kernel that's running"},
			{Name: "kubelet", Version: g.KubeletVersion, Type: "Kubernetes", Source: "kubernetes"},
			{Name: engine, Version: version, Type: "container runtime"},
		},
		Kernel: &Kernel{Version: g.KernelVersion},
		Context: []assess.Fact{
			{Kind: "os", Text: fmt.Sprintf("%s, %s, on %d nodes", g.OsImage, g.Architecture, len(g.names))},
			{Kind: "exposure", Text: "every container on these nodes shares this kernel"},
		},
		Gaps: []string{"the nodes' kernel modules, CPU features and other packages aren't visible through Kubernetes"},
	}
	if g.windows() {
		inv.Kernel, inv.Packages = nil, inv.Packages[1:]
		inv.Gaps = []string{"Windows itself isn't checked, only what Kubernetes runs on it"}
	}
	// Talos is one piece of software, with advisories of its own
	if m := talos.FindStringSubmatch(g.OsImage); m != nil {
		inv.Packages = append(inv.Packages, Package{Name: "talos", Version: m[1], Type: "operating system"})
	}
	return inv
}

// NodeAudience is who a node's collector asks Kubernetes to make its token for. Such a token is no
// use for anything else, so the Kubernetes API itself refuses it.
const NodeAudience = "smm-collector"

// NodeOf asks Kubernetes whose token this is and gives the node that its pod runs on. It has to belong
// to a service account in the collector's own namespace.
func (a API) NodeOf(ctx context.Context, token, account string) (string, error) {
	namespace, err := os.ReadFile(cmp.Or(a.NamespaceFile, filepath.Join(identity, "namespace")))
	if err != nil {
		return "", fmt.Errorf("the pod's own namespace: %w", err)
	}
	ns := strings.TrimSpace(string(namespace))
	body, err := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": map[string]any{"token": token, "audiences": []string{NodeAudience}}})
	if err != nil {
		return "", err
	}
	var review struct {
		Status struct {
			Authenticated bool
			Audiences     []string
			User          struct {
				Username string
				Extra    map[string][]string
			}
		}
	}
	if err := a.ask(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/tokenreviews", bytes.NewReader(body), &review); err != nil {
		return "", err
	}
	s := review.Status
	pods := s.User.Extra["authentication.kubernetes.io/pod-name"]
	if !s.Authenticated || !slices.Contains(s.Audiences, NodeAudience) || s.User.Username != "system:serviceaccount:"+ns+":"+account || len(pods) != 1 {
		return "", ErrNotANode
	}
	var found struct{ Items []object }
	q := url.Values{"fieldSelector": {"metadata.name=" + pods[0]}}
	if err := a.get(ctx, "/api/v1/namespaces/"+url.PathEscape(ns)+"/pods?"+q.Encode(), &found); err != nil {
		return "", err
	}
	var spec struct{ NodeName string }
	if len(found.Items) != 1 || json.Unmarshal(found.Items[0].Spec, &spec) != nil || spec.NodeName == "" {
		return "", ErrNotANode
	}
	return spec.NodeName, nil
}

// ErrNotANode is for a token that isn't a node's collector's.
var ErrNotANode = errors.New("that isn't the token of a node's collector")
