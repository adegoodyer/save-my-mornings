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
	page    int // how many objects are asked for at a time: 100 when 0
}

// Lookup finds the addresses of a name.
type Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

const identity = "/var/run/secrets/kubernetes.io/serviceaccount"

// InCluster is the API of the cluster that this runs in. dns may name the DNS server for Outside.
func InCluster(dns string) (API, error) {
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
		URL: "https://" + net.JoinHostPort(host, port), TokenFile: filepath.Join(identity, "token"),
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

// kindPaths are the only lists that are ever asked for.
var kindPaths = map[string]string{
	"pods":                                 "/api/v1/pods",
	"services":                             "/api/v1/services",
	"nodes":                                "/api/v1/nodes",
	"ingresses.networking.k8s.io":          "/apis/networking.k8s.io/v1/ingresses",
	"networkpolicies.networking.k8s.io":    "/apis/networking.k8s.io/v1/networkpolicies",
	"ingressroutes.traefik.io":             "/apis/traefik.io/v1alpha1/ingressroutes",
	"ingressroutetcps.traefik.io":          "/apis/traefik.io/v1alpha1/ingressroutetcps",
	"middlewares.traefik.io":               "/apis/traefik.io/v1alpha1/middlewares",
	"httproutes.gateway.networking.k8s.io": "/apis/gateway.networking.k8s.io/v1/httproutes",
	"ciliumnetworkpolicies.cilium.io":      "/apis/cilium.io/v2/ciliumnetworkpolicies",
}

func (a API) list(ctx context.Context, kinds string) ([]object, error) {
	var out []object
	for kind := range strings.SplitSeq(kinds, ",") {
		path, ok := kindPaths[kind]
		if !ok {
			return nil, fmt.Errorf("%s isn't something a cluster's collector reads", kind)
		}
		found, err := a.pages(ctx, path)
		if errors.Is(err, errExpired) { // the list changed too much while it was read, so start again
			found, err = a.pages(ctx, path)
		}
		if errors.Is(err, errNotThere) {
			err = errNoKind
		}
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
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

// Trivy Operator's lists are far larger than everything else together, so they aren't read yet.
func (a API) packageLists(context.Context) ([]object, error) { return nil, errNotRead }

var (
	errNotThere = errors.New("the cluster doesn't have it")
	errExpired  = errors.New("the list changed while it was being read")
)

func (a API) get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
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
	case http.StatusOK:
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
	_ = json.NewEncoder(h).Encode([]any{systems, c.Gaps})
	return hex.EncodeToString(h.Sum(nil))
}
