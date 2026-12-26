package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Clusters reads Kubernetes clusters with the kubectl command, so kubeconfig logins work as
// they do now. It never asks for Secrets, or for the values of environment variables.
type Clusters struct {
	Command string // default "kubectl"
	// Lookup finds the addresses of a name. Default: the DNS server that this machine uses.
	Lookup Lookup
}

// kube is how a cluster is read: with kubectl or from inside it.
type kube interface {
	// list gives every object of some kinds, failing with errNoKind if the cluster doesn't have one
	list(ctx context.Context, kinds string) ([]object, error)
	configMap(ctx context.Context, namespace, name string) (map[string]string, error) // errNoMap if there's none
	version(ctx context.Context) (string, error)
	groups(ctx context.Context) (map[string][]string, error) // the API groups it has and their versions, the preferred one first
	// packages finds out what's in the images of these containers and says so for each
	packages(ctx context.Context, all []running) (func(running) listed, error)
	// nodes gives a system for each kind of node, what their kernels have and which said nothing
	nodes(objects []object) (systems []Inventory, kernels map[string]string, waiting []string)
}

var errNoKind = errors.New("the cluster doesn't have that kind of object")

// running is one container that runs in the cluster. It can stand for several that are the same.
type running struct {
	pod
	container
	name       string
	shortLived bool
	image      RunningImage
}

// listed is what's known about the packages in a container.
type listed struct {
	os       string
	packages []Package
	image    string // the key of the image that has the rest, if they're sent apart
	gap      string // why they aren't known
}

// Cluster is what runs in a cluster: one inventory for each different container, one for each
// kind of node and one for the control plane.
type Cluster struct {
	Name    string
	Systems []Inventory
	Gaps    []string
	Kernels map[string]string // by the system's name: what the nodes' collectors read, for ParseMachine
	Waiting []string          // nodes whose collectors haven't reported
}

// Images are the keys of the images that its systems' packages are in.
func (c Cluster) Images() []string {
	var out []string
	for _, s := range c.Systems {
		if s.Image != "" {
			out = append(out, s.Image)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// what is read, besides the settings of the programs in settings.go. Nothing else is asked for.
const (
	coreKinds   = "pods,services,nodes,ingresses.networking.k8s.io,networkpolicies.networking.k8s.io"
	reportsKind = "sbomreports.aquasecurity.github.io"
)

// routeKinds are asked for if the cluster has them. Every cluster has Ingress, which is in coreKinds.
var routeKinds = []string{
	"httproutes.gateway.networking.k8s.io", "grpcroutes.gateway.networking.k8s.io", "tlsroutes.gateway.networking.k8s.io", "tcproutes.gateway.networking.k8s.io",
	"routes.route.openshift.io", "virtualservices.networking.istio.io",
	"ingressroutes.traefik.io", "ingressroutetcps.traefik.io", "ingressroutes.traefik.containo.us", "ingressroutetcps.traefik.containo.us",
	"ciliumnetworkpolicies.cilium.io",
}

// otherRoutes are ways into a cluster that smm can't read, by the API group they add to it.
var otherRoutes = map[string]string{
	"apisix.apache.org": "Apache APISIX", "configuration.konghq.com": "Kong", "gateway.solo.io": "Gloo Gateway", "getambassador.io": "Emissary-ingress", "k8s.nginx.org": "NGINX Ingress Controller",
	"projectcontour.io": "Contour", "serving.knative.dev": "Knative", "zalando.org": "Skipper",
}

func groupOf(kind string) string { _, group, _ := strings.Cut(kind, "."); return group }

type meta struct {
	Name, Namespace   string
	ResourceVersion   string
	CreationTimestamp time.Time
	Labels            map[string]string
	OwnerReferences   []struct{ Kind, Name string }
}

type object struct {
	Kind     string
	Metadata meta
	Spec     json.RawMessage
	Status   json.RawMessage
	Report   json.RawMessage
}

type container struct {
	Name, Image     string
	Command, Args   []string
	RestartPolicy   string
	SecurityContext struct{ Privileged *bool }
	Ports           []struct{ HostPort int }
	// names only: a variable's value can be a password
	Env          []struct{ Name string }
	EnvFrom      []json.RawMessage
	VolumeMounts []mount
}

// mount is where a volume is in a container. With a SubPath it's one file or folder of it.
type mount struct{ Name, MountPath, SubPath string }

// volume is named after what it holds. What's in a Secret is only read with somebody's own access,
// after a yes: see Clusters.Setting.
type volume struct {
	Name      string
	ConfigMap *held
	Secret    *held
	Projected *struct {
		Sources []struct{ ConfigMap, Secret *held }
	}
}

// held is a ConfigMap or a Secret, whose name has another field when it's a volume of its own.
type held struct {
	Name, SecretName string
	Items            []struct{ Key, Path string }
}

type pod struct {
	meta
	Spec struct {
		HostNetwork bool
		NodeName    string
		Containers  []container
		// Kubernetes lists sidecars here too: those that always restart keep running
		InitContainers []container
		Volumes        []volume
	}
	Status struct {
		Phase                                    string
		ContainerStatuses, InitContainerStatuses []struct{ Name, ImageID string }
	}
}

type service struct {
	meta
	Spec struct {
		Type        string
		Selector    map[string]string
		ExternalIPs []string
	}
	Status struct {
		LoadBalancer struct {
			Ingress []struct{ IP, Hostname string }
		}
	}
}

type policy struct {
	namespace string
	selector  map[string]string
	simple    bool // false when it uses expressions, which aren't worked out here
}

// Read reads the cluster that a kubeconfig context names. The context has to be given: the
// current one may have been changed by another terminal.
func (c Clusters) Read(ctx context.Context, kubeContext string) (Cluster, error) {
	if kubeContext == "" || strings.HasPrefix(kubeContext, "-") {
		return Cluster{}, fmt.Errorf("%q isn't a kubeconfig context", kubeContext)
	}
	return readCluster(ctx, kubectl{c, kubeContext}, kubeContext, reach(c.Lookup))
}

func readCluster(ctx context.Context, k kube, name string, who func(context.Context, string) origin) (Cluster, error) {
	out := Cluster{Name: name}
	core, err := k.list(ctx, coreKinds)
	if err != nil {
		return Cluster{}, err
	}
	groups, err := k.groups(ctx)
	if err != nil {
		out.Gaps = append(out.Gaps, "which kinds of route the cluster has couldn't be read, so who can reach a system may be wrong: "+err.Error())
	}
	var unreadable []string
	for group, name := range otherRoutes {
		if _, ok := groups[group]; ok {
			unreadable = append(unreadable, name)
		}
	}
	slices.Sort(unreadable)
	if len(unreadable) > 0 {
		out.Gaps = append(out.Gaps, "routes from "+strings.Join(unreadable, " and ")+" can't be read, so more may be reachable from outside the cluster than is shown")
	}
	var routes []object
	for _, kind := range routeKinds {
		if _, ok := groups[groupOf(kind)]; !ok && err == nil {
			continue
		}
		found, err := k.list(ctx, kind)
		if err != nil {
			out.missing(kind, err)
			continue
		}
		routes = append(routes, found...)
	}
	packages := func(all []running) func(running) listed {
		of, err := k.packages(ctx, all)
		if err != nil {
			out.Gaps = append(out.Gaps, err.Error())
		}
		return of
	}
	version, err := k.version(ctx)
	if err != nil {
		out.Gaps = append(out.Gaps, "the control plane's version couldn't be read")
	}
	seen := asked{kube: k}
	if err := out.build(core, routes, version, unreadable, packages, k.nodes, func(hosts map[string][]string) map[string]origin { return origins(ctx, hosts, who) },
		func(p pod, k container) ([]string, error) { return settingsOf(ctx, p, k, &seen) }); err != nil {
		return Cluster{}, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// missing notes a kind that couldn't be read, unless the cluster just doesn't have it.
func (c *Cluster) missing(kind string, err error) {
	if !errors.Is(err, errNoKind) {
		c.Gaps = append(c.Gaps, kind+" couldn't be read, so who can reach a system may be wrong: "+err.Error())
	}
}

// kubectl reads the cluster that one kubeconfig context names.
type kubectl struct {
	Clusters
	context string
}

func (k kubectl) list(ctx context.Context, kinds string) ([]object, error) {
	b, err := k.run(ctx, "get", kinds, "--all-namespaces", "--output=json")
	if err != nil && strings.Contains(err.Error(), "the server doesn't have a resource type") {
		return nil, errNoKind
	} else if err != nil {
		return nil, err
	}
	var l struct{ Items []object }
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("kubectl's answer: %w", err)
	}
	return l.Items, nil
}

// packages come from Trivy Operator's lists, if the cluster has it.
func (k kubectl) packages(ctx context.Context, _ []running) (func(running) listed, error) {
	reports, err := k.list(ctx, reportsKind)
	if err != nil {
		err = fmt.Errorf("packages in images aren't known, as Trivy Operator's package lists couldn't be read: %w", err)
	}
	type list struct {
		Image
		about named
	}
	lists, byRepo := map[string]list{}, map[string][]list{}
	for _, o := range reports {
		img, image, err := readReport(o)
		if err != nil {
			return func(running) listed { return listed{} }, err
		}
		l := list{img, image}
		lists[filedUnder(o.Metadata)] = l
		byRepo[image.repo] = append(byRepo[image.repo], l)
	}
	return func(r running) listed {
		runs := nameOf(r.Image)
		for _, key := range r.filed() {
			// what a StatefulSet runs can change while its name stays, so its list may be an old one
			if l, ok := lists[key]; ok && l.about.same(runs) {
				return listed{os: l.OS, packages: l.Packages}
			}
		}
		for _, l := range byRepo[runs.repo] { // another system may run the same image
			if l.about.same(runs) {
				return listed{os: l.OS, packages: l.Packages}
			}
		}
		if len(reports) == 0 {
			return listed{}
		}
		return listed{gap: "there's no package list for image " + r.Image}
	}, err
}

// filed are the names that Trivy Operator may file a container's list under: what owns the pod or the
// pod itself.
func (r running) filed() []string {
	kind, _ := r.owner()
	return []string{strings.Join([]string{r.Namespace, kind, r.reported(), r.Name}, "/"), strings.Join([]string{r.Namespace, "Pod", r.pod.Name, r.Name}, "/")}
}

func filedUnder(m meta) string {
	label := func(s string) string { return m.Labels["trivy-operator."+s] }
	return strings.Join([]string{label("resource.namespace"), label("resource.kind"), label("resource.name"), label("container.name")}, "/")
}

func (k kubectl) configMap(ctx context.Context, namespace, name string) (map[string]string, error) {
	b, err := k.run(ctx, "get", "configmap", name, "--namespace", namespace, "--output=json")
	if err != nil && strings.Contains(err.Error(), "NotFound") {
		return nil, errNoMap
	} else if err != nil {
		return nil, err
	}
	var m struct{ Data map[string]string }
	err = json.Unmarshal(b, &m)
	return m.Data, err
}

func (k kubectl) groups(ctx context.Context) (map[string][]string, error) {
	b, err := k.run(ctx, "get", "--raw", "/apis")
	if err != nil {
		return nil, err
	}
	var l groupList
	err = json.Unmarshal(b, &l)
	return l.versions(), err
}

// groupList is the Kubernetes API's own list of what it has.
type groupList struct {
	Groups []struct {
		Name             string
		Versions         []struct{ Version string }
		PreferredVersion struct{ Version string }
	}
}

func (l groupList) versions() map[string][]string {
	out := map[string][]string{}
	for _, g := range l.Groups {
		all := []string{g.PreferredVersion.Version}
		for _, v := range g.Versions {
			if v.Version != g.PreferredVersion.Version {
				all = append(all, v.Version)
			}
		}
		out[g.Name] = all
	}
	return out
}

func (k kubectl) version(ctx context.Context) (string, error) {
	b, err := k.run(ctx, "version", "--output=json")
	if err != nil {
		return "", err
	}
	var v struct{ ServerVersion struct{ GitVersion string } }
	err = json.Unmarshal(b, &v)
	return v.ServerVersion.GitVersion, err
}

func (k kubectl) run(ctx context.Context, args ...string) ([]byte, error) {
	command := k.Command
	if command == "" {
		command = "kubectl"
	}
	cmd := exec.CommandContext(ctx, command, append([]string{"--context", k.context}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("kubectl: %w: %s", err, lastLine(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// build works out the systems. unreadable is what else routes requests into the cluster.
func (c *Cluster) build(core, routes []object, version string, unreadable []string, packages func([]running) func(running) listed, nodeSystems func([]object) ([]Inventory, map[string]string, []string), origins func(map[string][]string) map[string]origin, settings func(pod, container) ([]string, error)) error {
	var pods []pod
	var services []service
	var policies []policy
	var nodes []object
	to := map[string][]string{}    // namespace/service to the routes that lead to it
	hosts := map[string][]string{} // route to its names
	for _, o := range slices.Concat(core, routes) {
		var err error
		switch o.Kind {
		case "Pod":
			p := pod{meta: o.Metadata}
			err = both(o, &p.Spec, &p.Status)
			pods = append(pods, p)
		case "Service":
			s := service{meta: o.Metadata}
			err = both(o, &s.Spec, &s.Status)
			services = append(services, s)
		case "Node":
			nodes = append(nodes, o)
		case "NetworkPolicy", "CiliumNetworkPolicy":
			var p policy
			p, err = readPolicy(o)
			policies = append(policies, p)
		case "Ingress", "IngressRoute", "IngressRouteTCP", "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "Route", "VirtualService":
			err = readRoute(o, to)
			hosts[routeID(o)] = routeHosts(o)
		}
		if err != nil {
			return fmt.Errorf("%s %s/%s: %w", o.Kind, o.Metadata.Namespace, o.Metadata.Name, err)
		}
	}
	at := origins(hosts)
	arch := architectures(nodes)

	var all []running
	seen := map[string]bool{}
	for _, p := range pods {
		if p.Status.Phase != "Running" {
			continue
		}
		owner, shortLived := p.called()
		images := map[string]string{}
		for _, s := range slices.Concat(p.Status.ContainerStatuses, p.Status.InitContainerStatuses) {
			images[s.Name] = s.ImageID
		}
		sidecars := slices.DeleteFunc(slices.Clone(p.Spec.InitContainers), func(k container) bool { return k.RestartPolicy != "Always" })
		for _, k := range slices.Concat(p.Spec.Containers, sidecars) {
			name := fmt.Sprintf("%s/%s, container %s", p.Namespace, owner, k.Name)
			if key := name + images[k.Name]; seen[key] {
				continue
			} else {
				seen[key] = true
			}
			all = append(all, running{pod: p, container: k, name: name, shortLived: shortLived, image: RunningImage{Name: k.Image, Digest: digestOf(images[k.Name]), Arch: arch[p.Spec.NodeName]}})
		}
	}
	contents := packages(all)
	for _, r := range all {
		p, k := r.pod, r.container
		inv := Inventory{Name: r.name, Collected: time.Now(), shortLived: r.shortLived, runs: r.image}
		l := contents(r)
		inv.OS, inv.Packages, inv.Image = l.os, append(slices.Clone(l.packages), itself(k.Image)), l.image
		if l.gap != "" {
			inv.Gaps = []string{l.gap}
		}
		inv.Context = p.context(k, inv, services, policies, to, at, unreadable)
		if l.image != "" {
			inv.Packages = inv.Packages[len(l.packages):] // they're sent with the image
		}
		says, err := settings(p, k)
		if err != nil && !slices.Contains(c.Gaps, p.Namespace+": "+err.Error()) {
			c.Gaps = append(c.Gaps, p.Namespace+": "+err.Error())
		}
		for _, s := range says {
			inv.Context = append(inv.Context, assess.Fact{Kind: "setting", Text: redact(s)})
		}
		inv.Settings = stamp(says)
		c.Systems = append(c.Systems, inv)
	}
	var kinds []Inventory
	kinds, c.Kernels, c.Waiting = nodeSystems(nodes)
	c.Systems = append(c.Systems, kinds...)
	if version != "" {
		c.Systems = append(c.Systems, Inventory{Name: "control plane", Collected: time.Now(), Packages: []Package{
			{Name: "kube-apiserver", Version: version, Type: "Kubernetes", Source: "kubernetes"}}})
	}
	return nil
}

func both(o object, spec, status any) error {
	if err := json.Unmarshal(o.Spec, spec); err != nil {
		return err
	}
	if len(o.Status) == 0 {
		return nil
	}
	return json.Unmarshal(o.Status, status)
}

// owner is the thing a person would recognise: the Deployment, not its ReplicaSet.
func (p pod) owner() (kind, name string) {
	if len(p.OwnerReferences) == 0 {
		return "Pod", p.Name
	}
	o := p.OwnerReferences[0]
	switch o.Kind {
	case "ReplicaSet": // of a Deployment or of an Argo Rollout
		for _, label := range []string{"pod-template-hash", "rollouts-pod-template-hash"} {
			if hash := p.Labels[label]; hash != "" {
				return o.Kind, strings.TrimSuffix(o.Name, "-"+hash)
			}
		}
	case "ReplicationController": // of OpenShift's DeploymentConfig, which numbers them
		if name := p.Labels["deploymentconfig"]; name != "" {
			return o.Kind, name
		}
	}
	return o.Kind, o.Name
}

// reported is the name Trivy Operator files the package list under.
func (p pod) reported() string {
	if len(p.OwnerReferences) == 0 {
		return p.Name
	}
	return p.OwnerReferences[0].Name
}

func (p pod) context(k container, inv Inventory, services []service, policies []policy, to map[string][]string, at map[string]origin, unreadable []string) []assess.Fact {
	var facts []assess.Fact
	add := func(kind, format string, a ...any) {
		facts = append(facts, assess.Fact{Kind: kind, Text: redact(fmt.Sprintf(format, a...))})
	}
	add("os", "%s, in container image %s", imageOS(inv, ""), publicName(k.Image))
	if start := slices.Concat(k.Command, k.Args); len(start) > 0 {
		add("command", "the container is started with: %s", strings.Join(start, " "))
	}
	if k.SecurityContext.Privileged != nil && *k.SecurityContext.Privileged {
		add("setting", "the container is privileged, so it can take over its node")
	}

	if p.Spec.HostNetwork {
		add("exposure", "it uses the node's own network, so anything it listens on is open on the node's address")
	}
	for _, port := range k.Ports {
		if port.HostPort != 0 {
			add("exposure", "port %d is open on the node's address", port.HostPort)
		}
	}
	found := false
	for _, s := range services {
		if s.Namespace != p.Namespace || !selects(s.Spec.Selector, p.Labels) {
			continue
		}
		found = true
		// how many, not which: addresses say nothing about a fault and may be private
		if n := len(to[s.Namespace+"/"+s.Name]); n > 0 {
			add("exposure", "routes into the cluster lead to it (%d), %s", n, from[whereFrom(to[s.Namespace+"/"+s.Name], at)])
		}
		switch s.Spec.Type {
		case "LoadBalancer":
			add("exposure", "a LoadBalancer Service leads to it, at %s", addresses(s))
		case "NodePort":
			add("exposure", "a NodePort Service opens it on every node's address")
		}
	}
	if found && len(unreadable) > 0 {
		// "routes into" counts as a way in, so that a private one isn't taken for the only one
		add("exposure", "the cluster has %s, whose routes into it can't be read here. One may lead to it, even from the internet", strings.Join(unreadable, " and "))
	}
	if !found && !p.Spec.HostNetwork {
		add("exposure", "no Service leads to it. A tunnel still could")
	}
	if !p.Spec.HostNetwork {
		n, unsure := 0, false
		for _, pol := range policies {
			if pol.namespace != p.Namespace {
				continue
			}
			unsure = unsure || !pol.simple
			if pol.simple && covers(pol.selector, p.Labels) {
				n++
			}
		}
		switch {
		case n > 0:
			add("exposure", "network policies (%d) limit which pods can connect to it or what it can reach", n)
		case unsure:
			add("exposure", "network policies in its namespace may apply to it")
		default:
			add("exposure", "no network policy applies, so any pod in the cluster can connect to it")
		}
	}
	return facts
}

// selects is how a Service picks pods: with no selector it picks none.
func selects(selector, labels map[string]string) bool {
	return len(selector) > 0 && covers(selector, labels)
}

// covers is how a network policy does: with no selector it picks every pod.
func covers(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func addresses(s service) string {
	var out []string
	for _, i := range s.Status.LoadBalancer.Ingress {
		a := "a named address"
		if ip, err := netip.ParseAddr(i.IP); err == nil {
			a = "a private address"
			if isPublic(ip) {
				a = "a public address"
			}
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return "no address yet"
	}
	return strings.Join(out, " and ")
}

func readPolicy(o object) (policy, error) {
	type selector struct {
		MatchLabels      map[string]string
		MatchExpressions []json.RawMessage
	}
	var s struct{ PodSelector, EndpointSelector *selector }
	if len(o.Spec) > 0 {
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return policy{}, err
		}
	}
	sel := s.PodSelector
	if sel == nil {
		sel = s.EndpointSelector
	}
	if sel == nil {
		return policy{namespace: o.Metadata.Namespace}, nil
	}
	labels := map[string]string{}
	for k, v := range sel.MatchLabels { // Cilium says where a label comes from
		labels[strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")] = v
	}
	return policy{o.Metadata.Namespace, labels, len(sel.MatchExpressions) == 0}, nil
}

func routeID(o object) string { return o.Kind + "/" + o.Metadata.Namespace + "/" + o.Metadata.Name }

var traefikHost = regexp.MustCompile("Host(?:SNI)?\\(`([^`]+)`\\)")

// routeHosts gives the names that a route answers to. They stay here: only what kind of
// address they lead to is said.
func routeHosts(o object) []string {
	var s struct {
		Rules     []struct{ Host string }  // Ingress
		Routes    []struct{ Match string } // Traefik
		Hostnames []string                 // Gateway API
		Hosts     []string                 // Istio
		Host      string                   // OpenShift
	}
	if json.Unmarshal(o.Spec, &s) != nil {
		return nil // readRoute says what's wrong with it
	}
	out := slices.Concat(s.Hostnames, s.Hosts)
	if s.Host != "" {
		out = append(out, s.Host)
	}
	for _, r := range s.Rules {
		if r.Host != "" {
			out = append(out, r.Host)
		}
	}
	for _, r := range s.Routes {
		for _, m := range traefikHost.FindAllStringSubmatch(r.Match, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// origin is who can use a route.
type origin int

const (
	unknownOrigin origin = iota
	privateOrigin
	publicOrigin
)

const (
	// FromItsNetwork and FromTheInternet are in the facts about a route.
	FromItsNetwork  = "it can be reached from its own network"
	FromTheInternet = "it can be reached from the internet"
)

// "outside" would be taken for the internet, though most clusters at home are only on the
// network there.
var from = map[origin]string{
	unknownOrigin: "so it can be reached from outside the cluster. Whether that's from the internet isn't known",
	privateOrigin: "at a private address, so " + FromItsNetwork + ". A tunnel could still lead to it from the internet",
	publicOrigin:  "at a public address, so " + FromTheInternet,
}

// whereFrom is the widest that any of the routes goes. One that isn't known doesn't hide
// behind a private one.
func whereFrom(routes []string, at map[string]origin) origin {
	out := privateOrigin
	for _, r := range routes {
		switch at[r] {
		case publicOrigin:
			return publicOrigin
		case unknownOrigin:
			out = unknownOrigin
		}
	}
	return out
}

// reach says who can use a name, going by its addresses. Without a lookup it asks the same DNS
// server that opening the page from here would.
func reach(look Lookup) func(context.Context, string) origin {
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return func(ctx context.Context, host string) origin {
		found, err := look(ctx, host)
		switch {
		case slices.ContainsFunc(found, isPublic):
			return publicOrigin
		case err != nil || len(found) == 0:
			return unknownOrigin
		}
		return privateOrigin
	}
}

// origins works out who can use each route from its names.
func origins(ctx context.Context, hosts map[string][]string, who func(context.Context, string) origin) map[string]origin {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out := map[string]origin{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for route, names := range hosts {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			o := privateOrigin
			if len(names) == 0 {
				o = unknownOrigin
			}
			for _, n := range names {
				if at := who(ctx, n); at == publicOrigin || o == privateOrigin {
					o = at
				}
			}
			mu.Lock()
			defer mu.Unlock()
			out[route] = o
		})
	}
	wg.Wait()
	return out
}

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !shared.Contains(a)
}

// shared is for carriers and for VPNs such as Tailscale.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// readRoute notes which routes into the cluster lead to each Service.
func readRoute(o object, to map[string][]string) error {
	type ref struct{ Kind, Name, Namespace string }
	link := func(r ref) {
		if r.Name == "" || r.Kind != "" && r.Kind != "Service" {
			return
		}
		ns := r.Namespace
		if ns == "" {
			ns = o.Metadata.Namespace
		}
		route := routeID(o)
		if key := ns + "/" + r.Name; !slices.Contains(to[key], route) {
			to[key] = append(to[key], route)
		}
	}
	switch o.Kind {
	case "Ingress":
		type backend struct{ Service ref }
		var s struct {
			DefaultBackend backend
			Rules          []struct {
				HTTP struct{ Paths []struct{ Backend backend } }
			}
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return err
		}
		link(s.DefaultBackend.Service)
		for _, r := range s.Rules {
			for _, p := range r.HTTP.Paths {
				link(p.Backend.Service)
			}
		}
	case "Route":
		var s struct {
			To                ref
			AlternateBackends []ref
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return err
		}
		for _, r := range append(s.AlternateBackends, s.To) {
			link(r)
		}
	case "VirtualService":
		type rule struct {
			Route []struct{ Destination struct{ Host string } }
		}
		var s struct {
			Hosts, Gateways []string
			HTTP, TLS, TCP  []rule
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return err
		}
		// without a gateway it's only for traffic inside the cluster. One without hosts belongs to
		// another that points to it, which may have one
		if len(s.Hosts) > 0 && !slices.ContainsFunc(s.Gateways, func(g string) bool { return g != "mesh" }) {
			return nil
		}
		for _, r := range slices.Concat(s.HTTP, s.TLS, s.TCP) {
			for _, d := range r.Route {
				// reviews, reviews.shop or reviews.shop.svc.cluster.local
				name, rest, _ := strings.Cut(d.Destination.Host, ".")
				namespace, _, _ := strings.Cut(rest, ".")
				link(ref{Name: name, Namespace: namespace})
			}
		}
	case "IngressRoute", "IngressRouteTCP", "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute":
		var s struct {
			Routes []struct{ Services []ref }    // Traefik
			Rules  []struct{ BackendRefs []ref } // Gateway API
		}
		if err := json.Unmarshal(o.Spec, &s); err != nil {
			return err
		}
		for _, r := range s.Routes {
			for _, b := range r.Services {
				link(b)
			}
		}
		for _, r := range s.Rules {
			for _, b := range r.BackendRefs {
				link(b)
			}
		}
	}
	return nil
}

// named is an image as somebody names it: a repository with a tag, a digest or both.
type named struct{ repo, tag, digest string }

func nameOf(image string) named {
	name, digest, _ := strings.Cut(image, "@")
	n := named{digest: digest}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, n.tag = name[:i], name[i+1:]
	}
	if n.tag == "" && digest == "" {
		n.tag = "latest" // what every container engine takes it to mean
	}
	first, rest, ok := strings.Cut(name, "/")
	if !ok || !strings.ContainsAny(first, ".:") && first != "localhost" {
		first, rest = "index.docker.io", name
	}
	if first == "docker.io" {
		first = "index.docker.io"
	}
	if first == "index.docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	n.repo = first + "/" + rest
	return n
}

// same reports whether two names are for one image. A digest decides, if both have one.
func (n named) same(m named) bool {
	if n.repo != m.repo {
		return false
	}
	if n.digest != "" && m.digest != "" {
		return n.digest == m.digest
	}
	return n.tag != "" && n.tag == m.tag
}

var talos = regexp.MustCompile(`^Talos \((v[\w.+-]+)\)$`)

var publicRegistries = []string{"docker.io", "gcr.io", "ghcr.io", "lscr.io", "mcr.microsoft.com", "public.ecr.aws", "quay.io", "registry.k8s.io"}

// publicName keeps a private registry's address out of what's sent.
func publicName(image string) string {
	first, rest, ok := strings.Cut(image, "/")
	if !ok || !strings.ContainsAny(first, ".:") || slices.Contains(publicRegistries, first) {
		return image
	}
	return rest + ", from a private registry"
}

// readReport reads one of Trivy Operator's package lists, with the image it's about.
func readReport(o object) (Image, named, error) {
	var r struct {
		Registry   struct{ Server string }
		Artifact   struct{ Repository, Tag, Digest string }
		Components struct {
			Components []struct {
				Type, Group, Name, Version, Purl string
				Properties                       []struct{ Name, Value string }
			}
		}
	}
	if err := json.Unmarshal(o.Report, &r); err != nil {
		return Image{}, named{}, fmt.Errorf("package list %s/%s: %w", o.Metadata.Namespace, o.Metadata.Name, err)
	}
	var l Image
	have := map[string]bool{}
	for _, c := range r.Components.Components {
		if c.Type == "operating-system" {
			l.OS = strings.TrimSpace(c.Name + " " + c.Version)
			continue
		}
		kind, _, _ := strings.Cut(strings.TrimPrefix(c.Purl, "pkg:"), "/")
		if c.Type != "library" || kind == "" {
			continue // a file that holds packages, not a package
		}
		p := Package{Name: c.Name, Version: c.Version, Type: kind}
		switch { // npm's @sigstore/core isn't just core
		case c.Group != "" && kind == "maven":
			p.Name = c.Group + ":" + c.Name
		case c.Group != "":
			p.Name = c.Group + "/" + c.Name
		}
		var epoch, version, release string
		for _, q := range c.Properties {
			switch strings.TrimPrefix(q.Name, "aquasecurity:trivy:") {
			case "SrcName":
				p.Source = q.Value
			case "SrcEpoch":
				epoch = q.Value + ":"
			case "SrcVersion":
				version = q.Value
			case "SrcRelease":
				release = "-" + q.Value
			case "FilePath":
				p.Paths = []string{q.Value}
			}
		}
		if p.Source == p.Name {
			p.Source = ""
		}
		if v := epoch + version + release; version != "" && v != p.Version {
			p.SourceVersion = v
		}
		if key := kind + "/" + p.Name + "@" + p.Version; !have[key] {
			have[key] = true
			l.Packages = append(l.Packages, p)
		}
	}
	return l, named{r.Registry.Server + "/" + r.Artifact.Repository, r.Artifact.Tag, r.Artifact.Digest}, nil
}

// digestOf takes the digest out of what a container engine says is running, such as
// docker.io/library/nginx@sha256:... or, for an image that was loaded by hand, just the digest.
func digestOf(id string) string {
	if _, digest, ok := strings.Cut(id, "@"); ok {
		return digest
	}
	if i := strings.LastIndex(id, "sha256:"); i >= 0 {
		return "local " + id[i:] // the engine's own name for it, which a registry doesn't know
	}
	return ""
}

// architectures gives each node's.
func architectures(nodes []object) map[string]string {
	out := map[string]string{}
	for _, n := range nodes {
		var s struct{ NodeInfo struct{ Architecture string } }
		if json.Unmarshal(n.Status, &s) == nil {
			out[n.Metadata.Name] = s.NodeInfo.Architecture
		}
	}
	return out
}

// nodes gives one system for each kind of node, named after the nodes.
func (k kubectl) nodes(objects []object) ([]Inventory, map[string]string, []string) {
	var out []Inventory
	for _, g := range nodeGroups(objects) {
		inv := g.inventory()
		inv.Name = "nodes " + strings.Join(g.names, ", ")
		out = append(out, inv)
	}
	return out, nil, nil
}
