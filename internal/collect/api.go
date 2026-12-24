package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// API reads the cluster that smm itself runs in, through the Kubernetes API with the pod's own
// identity. Like Clusters, it never asks for Secrets or keeps the values of environment variables.
type API struct {
	URL       string
	TokenFile string // read for each request, as Kubernetes replaces it. Empty for none
	Client    *http.Client
	// Inside finds the addresses of a name with the cluster's own DNS
	Inside Lookup
	// Outside, if it's set, does so with a DNS server that sees what people outside see
	Outside Lookup
	Images  *Images
	Nodes   *Nodes // what the nodes' collectors say. Nil if there are none
	// NamespaceFile has the pod's own namespace, for tests to replace
	NamespaceFile string
	accept        string // what to ask for: whole objects when empty
	page          int    // how many objects are asked for at a time: 100 when 0
}

// Lookup finds the addresses of a name.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

const identity = "/var/run/secrets/kubernetes.io/serviceaccount"

// InCluster is the API of the cluster that this runs in. dns may name the DNS server for Outside.
func InCluster(dns string, images *Images) (API, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return API{}, errors.New("--cluster reads the Kubernetes cluster that smm runs in, but this isn't a pod in one")
	}
	ca, err := os.ReadFile(filepath.Join(identity, "ca.crt"))
	if err != nil {
		return API{}, fmt.Errorf("the pod has no Kubernetes identity, so check that its service account's token is mounted: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return API{}, errors.New("the cluster's certificate authority can't be read")
	}
	a := API{
		Images: images,
		URL:    "https://" + net.JoinHostPort(host, port), TokenFile: filepath.Join(identity, "token"),
		Client: &http.Client{
			Timeout:   time.Minute,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, IdleConnTimeout: 30 * time.Second}, // never through a proxy
			// the token isn't for anybody else
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if dns != "" {
		if a.Outside, err = lookupAt(dns); err != nil {
			return API{}, err
		}
	}
	return a, nil
}

// lookupAt asks one DNS server, given as an address with or without a port.
func lookupAt(server string) (Lookup, error) {
	at, err := netip.ParseAddrPort(server)
	if err != nil {
		ip, err := netip.ParseAddr(server)
		if err != nil {
			return nil, fmt.Errorf("%q isn't the address of a DNS server, such as 192.0.2.53", server)
		}
		at = netip.AddrPortFrom(ip, 53)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, at.String())
	}}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		return r.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".") // not a name inside the cluster
	}, nil
}

// Read reads the cluster.
func (a API) Read(ctx context.Context) (Cluster, error) {
	return readCluster(ctx, a, "this cluster", a.who)
}

// who can use a name. Inside a cluster, DNS may give a private address for a site that's on the
// internet, so without a server outside to ask, a private address proves nothing.
func (a API) who(ctx context.Context, host string) origin {
	inside := reach(a.Inside)(ctx, host)
	switch {
	case inside == publicOrigin:
		return publicOrigin
	case a.Outside != nil:
		return reach(a.Outside)(ctx, host)
	}
	return unknownOrigin
}

// corePaths are the lists that every cluster has. Those of routeKinds and middlewares are the only
// others that are ever asked for.
var corePaths = map[string]string{
	"pods": "/api/v1/pods", "services": "/api/v1/services", "nodes": "/api/v1/nodes",
	"ingresses.networking.k8s.io": "/apis/networking.k8s.io/v1/ingresses", "networkpolicies.networking.k8s.io": "/apis/networking.k8s.io/v1/networkpolicies",
}

func (a API) list(ctx context.Context, kinds string) ([]object, error) {
	var out []object
	for kind := range strings.SplitSeq(kinds, ",") {
		found, err := a.kind(ctx, kind)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

func (a API) kind(ctx context.Context, kind string) ([]object, error) {
	if path, ok := corePaths[kind]; ok {
		return a.whole(ctx, path)
	}
	if !slices.Contains(routeKinds, kind) && kind != middlewareKind {
		return nil, fmt.Errorf("%s isn't something a cluster's collector reads", kind)
	}
	groups, err := a.groups(ctx)
	if err != nil {
		return nil, err
	}
	name, group, _ := strings.Cut(kind, ".")
	for _, version := range groups[group] { // an older one may be all that has it
		found, err := a.whole(ctx, "/apis/"+group+"/"+url.PathEscape(version)+"/"+name)
		if !errors.Is(err, errNotThere) {
			return found, err
		}
	}
	return nil, errNoKind
}

// whole reads a list, starting again once if it changed too much while it was being read.
func (a API) whole(ctx context.Context, path string) ([]object, error) {
	found, err := a.pages(ctx, path)
	if errors.Is(err, errExpired) {
		found, err = a.pages(ctx, path)
	}
	return found, err
}

func (a API) groups(ctx context.Context) (map[string][]string, error) {
	var l groupList
	err := a.get(ctx, "/apis", &l)
	return l.versions(), err
}

// pages reads a list a part at a time, as a large cluster's can take more memory than a
// collector has.
func (a API) pages(ctx context.Context, path string) ([]object, error) {
	var out []object
	next := ""
	for {
		var l struct {
			Kind     string
			Metadata struct{ Continue string }
			Items    []object
		}
		q := url.Values{"limit": {fmt.Sprint(cmp.Or(a.page, 100))}}
		if next != "" {
			q.Set("continue", next)
		}
		if err := a.get(ctx, path+"?"+q.Encode(), &l); err != nil {
			return nil, err
		}
		for _, o := range l.Items {
			o.Kind = cmp.Or(o.Kind, strings.TrimSuffix(l.Kind, "List")) // a list only says it once
			out = append(out, o)
		}
		if next = l.Metadata.Continue; next == "" {
			return out, nil
		}
	}
}

func (a API) configMap(ctx context.Context, namespace, name string) (map[string]string, error) {
	var m struct{ Data map[string]string }
	err := a.get(ctx, "/api/v1/namespaces/"+url.PathEscape(namespace)+"/configmaps/"+url.PathEscape(name), &m)
	if errors.Is(err, errNotThere) {
		err = errNoMap
	}
	return m.Data, err
}

func (a API) version(ctx context.Context) (string, error) {
	var v struct{ GitVersion string }
	err := a.get(ctx, "/version", &v)
	return v.GitVersion, err
}

// packages come from the lists that Trivy Operator already made, if the cluster has it. The rest come from
// scanning the image. Trivy Operator's lists are far larger than everything else together, so only those
// that are needed are read, one at a time.
func (a API) packages(ctx context.Context, all []running) (func(running) listed, error) {
	var images []RunningImage
	unknown := map[string][]running{}
	for _, r := range all {
		images = append(images, r.image)
		if !a.Images.has(r.image.Key()) {
			unknown[r.image.Key()] = append(unknown[r.image.Key()], r)
		}
	}
	var err error
	if len(unknown) > 0 {
		err = a.fromTrivy(ctx, unknown)
	}
	switch {
	case errors.Is(err, errNoTrivy) && a.Images.Scan != nil:
		err = nil
	case errors.Is(err, errNoTrivy):
	case err != nil && a.Images.Scan != nil:
		a.Images.say("Trivy Operator's package lists couldn't be read, so its images are scanned: %v", err)
		err = nil
	case err != nil:
		err = fmt.Errorf("packages in images aren't known, as Trivy Operator's package lists couldn't be read: %w", err)
	}
	a.Images.keep(images)
	return func(r running) listed { return a.Images.listed(r.image) }, err
}

const trivyGroup = "aquasecurity.github.io"

var errNoTrivy = errors.New("the packages inside containers aren't known, as the cluster doesn't have Trivy Operator and the collector has no scanner")

// fromTrivy saves Trivy Operator's list for each of the images that it has one for.
func (a API) fromTrivy(ctx context.Context, unknown map[string][]running) error {
	groups, err := a.groups(ctx)
	if err != nil {
		return err
	} else if len(groups[trivyGroup]) == 0 {
		return errNoTrivy
	}
	base := "/apis/" + trivyGroup + "/" + url.PathEscape(groups[trivyGroup][0])
	names, err := a.names(ctx, base+"/sbomreports")
	if errors.Is(err, errNotThere) {
		return errNoTrivy
	} else if err != nil {
		return err
	}
	filed, there := map[string][]meta{}, map[string]bool{}
	for _, m := range names {
		filed[filedUnder(m)] = append(filed[filedUnder(m)], m)
		there[m.version()] = true
	}
	refused := map[string]bool{}
	for v := range a.Images.refused {
		if there[v] {
			refused[v] = true
		}
	}
	a.Images.refused = refused
	for key, rs := range unknown {
		var lists []meta
		for _, r := range rs {
			if movingTag(r.Image) && a.Images.Scan != nil {
				continue // a list only says latest, which may have been another image by then
			}
			for _, f := range r.filed() {
				lists = append(lists, filed[f]...)
			}
		}
		slices.SortStableFunc(lists, func(x, y meta) int { return y.CreationTimestamp.Compare(x.CreationTimestamp) })
		for _, m := range lists {
			if refused[m.version()] {
				continue
			}
			var o object
			if err := a.get(ctx, base+"/namespaces/"+url.PathEscape(m.Namespace)+"/sbomreports/"+url.PathEscape(m.Name), &o); errors.Is(err, errNotThere) {
				continue
			} else if err != nil {
				return err
			}
			img, about, err := readReport(o)
			// what a StatefulSet runs can change while its name stays, so its list may be an old one
			if err != nil || !about.same(nameOf(rs[0].Image)) || len(img.Packages) == 0 {
				refused[m.version()] = true
				continue
			}
			if err := a.Images.save(key, img); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

func (m meta) version() string { return m.Namespace + "/" + m.Name + "@" + m.ResourceVersion }

// movingTag reports whether an image is asked for by a name that always means the newest.
func movingTag(image string) bool {
	name, digest, _ := strings.Cut(image, "@")
	i := strings.LastIndex(name, ":")
	return digest == "" && (i <= strings.LastIndex(name, "/") || name[i+1:] == "latest")
}

// names reads who a list's objects are without what's in them.
func (a API) names(ctx context.Context, path string) ([]meta, error) {
	a.accept = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
	found, err := a.whole(ctx, path)
	out := make([]meta, len(found))
	for i, o := range found {
		out[i] = o.Metadata
	}
	return out, err
}

var (
	errNotThere = errors.New("the cluster doesn't have it")
	errExpired  = errors.New("the list changed while it was being read")
)

func (a API) get(ctx context.Context, path string, into any) error {
	return a.ask(ctx, http.MethodGet, path, nil, into)
}

func (a API) ask(ctx context.Context, method, path string, body io.Reader, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, a.URL+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", cmp.Or(a.accept, "application/json"))
	if a.TokenFile != "" {
		token, err := os.ReadFile(a.TokenFile)
		if err != nil {
			return fmt.Errorf("the pod's Kubernetes token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	resp, err := cmp.Or(a.Client, http.DefaultClient).Do(req)
	if err != nil {
		return fmt.Errorf("the Kubernetes API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(into); err != nil {
			return fmt.Errorf("the Kubernetes API's answer: %w", err)
		}
		return nil
	case http.StatusNotFound:
		return errNotThere
	case http.StatusGone:
		return errExpired
	}
	var says struct{ Message string }
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&says)
	return fmt.Errorf("the Kubernetes API said %s: %s", resp.Status, cmp.Or(brief(says.Message), "no reason given"))
}

// Digest changes when anything about the cluster does, apart from when it was read.
func (c Cluster) Digest() string {
	systems := slices.Clone(c.Systems)
	for i := range systems {
		systems[i].Collected = time.Time{}
	}
	h := sha256.New()
	_ = json.NewEncoder(h).Encode([]any{systems, c.Gaps, c.Kernels})
	return hex.EncodeToString(h.Sum(nil))
}
