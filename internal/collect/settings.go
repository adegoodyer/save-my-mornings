package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// Settings are read for a few programs that say in one known place which of their features are
// on. Many vulnerabilities need one that usually isn't. Only what's listed here is kept: the
// rest of a ConfigMap never goes into a fact.
type program struct {
	name   string
	images []string // the last part of an image's name
	maps   []source
}

// source is a ConfigMap in the program's own namespace.
type source struct {
	name     string
	required bool // without it, it's another program or set up in another way
	shown    []string
	hidden   []string // only whether it's set, as what it's set to may be private
}

var programs = []program{
	{"Argo CD", []string{"argocd"}, []source{
		{"argocd-cm", true, []string{
			"admin.enabled", "application.sync.impersonation.enabled", "exec.enabled", "helm.enable", "helm.valuesFileSchemes", "jsonnet.enable", "kustomize.buildOptions",
			"kustomize.enable", "oidc.tls.insecure.skip.verify", "statusbadge.enabled", "users.anonymous.enabled",
		}, []string{"application.links", "dex.config", "extension.config", "oidc.config", "project.links", "resource.customizations.actions", "resource.links"}},
		{"argocd-cmd-params-cm", false, []string{
			"applicationsetcontroller.enable.progressive.syncs", "applicationsetcontroller.enable.scm.providers", "applicationsetcontroller.profile.enabled", "commitserver.profile.enabled",
			"controller.profile.enabled", "dexserver.disable.tls", "hydrator.enabled", "notificationscontroller.selfservice.enabled", "reposerver.allow.oob.symlinks", "reposerver.disable.tls",
			"reposerver.enable.git.submodule", "reposerver.profile.enabled", "server.disable.auth", "server.enable.proxy.extension", "server.insecure", "server.profile.enabled",
		}, []string{"application.namespaces", "applicationsetcontroller.allowed.scm.providers", "applicationsetcontroller.namespaces"}},
	}},
	{"Cilium", []string{"cilium", "operator-generic"}, []source{
		{"cilium-config", true, []string{
			"clustermesh-enable-mcs-api", "datapath-mode", "enable-bgp-control-plane", "enable-egress-gateway", "enable-envoy-config", "enable-gateway-api", "enable-host-firewall", "enable-hubble",
			"enable-ingress-controller", "enable-ipsec", "enable-ipv6", "enable-k8s-networkpolicy", "enable-l2-announcements", "enable-l7-proxy", "enable-local-redirect-policy", "enable-policy",
			"enable-sctp", "enable-source-ip-verification", "enable-vtep", "enable-wireguard", "external-envoy-proxy", "hubble-disable-tls", "identity-allocation-mode", "kube-proxy-replacement",
			"mesh-auth-enabled", "policy-audit-mode", "routing-mode", "tunnel-protocol",
		}, nil},
	}},
}

// settingsOf says what a container's program has on and off, if it's one that's known. A
// problem is for the list of gaps.
func (c Clusters) settingsOf(ctx context.Context, kubeContext string, p pod, k container, seen *asked) (facts []string, problem error) {
	base := path.Base(itself(k.Image).Name)
	for _, known := range programs {
		if !slices.Contains(known.images, base) {
			continue
		}
		for _, s := range known.maps {
			data, err := seen.configMap(ctx, c, kubeContext, p.Namespace, s.name)
			if errors.Is(err, errNoMap) && s.required {
				return nil, nil
			} else if err != nil && !errors.Is(err, errNoMap) {
				return nil, fmt.Errorf("%s's settings couldn't be read: %w", known.name, err)
			}
			facts = append(facts, s.says(known.name, data))
		}
	}
	switch base {
	case "coredns":
		return c.corefile(ctx, kubeContext, p, seen)
	case "traefik":
		return c.traefik(ctx, kubeContext, p, k, seen)
	}
	return facts, nil
}

// says puts the settings that are known into words. A whole ConfigMap was read, so one that
// isn't in it isn't set.
func (s source) says(program string, data map[string]string) string {
	var set, unset []string
	for _, key := range slices.Sorted(slices.Values(slices.Concat(s.shown, s.hidden))) {
		found := false
		for _, have := range slices.Sorted(maps.Keys(data)) {
			// kustomize.buildOptions.v5.0.0 and extension.config.metrics are more of the same
			if have != key && !strings.HasPrefix(have, key+".") {
				continue
			}
			found = true
			switch value := strings.Join(strings.Fields(data[have]), " "); {
			case slices.Contains(s.hidden, key):
				set = append(set, have+" is set")
			case value == "":
				set = append(set, have+" is empty")
			default:
				set = append(set, have+" is "+brief(value))
			}
		}
		if !found {
			unset = append(unset, key)
		}
	}
	text := fmt.Sprintf("%s keeps these settings in the ConfigMap %s, which was read. ", program, s.name)
	if len(set) > 0 {
		text += "Set there: " + strings.Join(set, ", ") + ". "
	}
	if len(unset) > 0 {
		text += "Not set there: " + strings.Join(unset, ", ") + ". "
	}
	return text + notShown
}

// notShown keeps a setting that isn't on the list from being taken for one that's off.
const notShown = "It may set others, which aren't shown here: nothing is known about a setting that isn't named"

func brief(s string) string {
	if len(s) > 100 {
		return strings.ToValidUTF8(s[:100], "") + "…"
	}
	return s
}

// corefile gives the plugins that CoreDNS uses and how it's asked. Zones and addresses stay here.
func (c Clusters) corefile(ctx context.Context, kubeContext string, p pod, seen *asked) ([]string, error) {
	for _, v := range p.Spec.Volumes {
		if v.ConfigMap == nil {
			continue
		}
		data, err := seen.configMap(ctx, c, kubeContext, p.Namespace, v.ConfigMap.Name)
		if err != nil && !errors.Is(err, errNoMap) {
			return nil, fmt.Errorf("CoreDNS's settings couldn't be read: %w", err)
		}
		if text, ok := data["Corefile"]; ok {
			return []string{readCorefile(text)}, nil
		}
	}
	return nil, nil
}

func readCorefile(text string) string {
	plugins, ways := map[string]bool{}, map[string]bool{}
	depth, imports := 0, false
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		switch {
		case words[0] == "import":
			imports = true
		case depth == 0 && words[0] != "}":
			for _, zone := range words {
				if zone == "{" || strings.HasPrefix(zone, "(") {
					continue
				}
				way := "plain DNS"
				if scheme, _, ok := strings.Cut(zone, "://"); ok && scheme != "dns" {
					way = scheme
				}
				ways[way] = true
			}
		case depth == 1 && words[0] != "}":
			plugins[words[0]] = true
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
	}
	list := func(m map[string]bool) string { return strings.Join(slices.Sorted(maps.Keys(m)), ", ") }
	out := fmt.Sprintf("CoreDNS's Corefile was read. It answers over: %s. It uses these plugins and no others: %s", list(ways), list(plugins))
	if imports {
		out = fmt.Sprintf("CoreDNS's Corefile was read, but it imports other files that weren't. In it, CoreDNS answers over: %s. It uses these plugins and maybe others: %s", list(ways), list(plugins))
	}
	return out
}

// traefik says whether the start options are all there is, as Traefik takes them from one place
// only, and which kinds of middleware there are.
func (c Clusters) traefik(ctx context.Context, kubeContext string, p pod, k container, seen *asked) ([]string, error) {
	options := slices.Concat(k.Command, k.Args)
	has := func(start string) bool {
		return slices.ContainsFunc(options, func(o string) bool { return strings.HasPrefix(strings.ToLower(o), start) })
	}
	elsewhere := !has("--") || has("--configfile") || len(k.EnvFrom) > 0 ||
		slices.ContainsFunc(k.Env, func(e struct{ Name string }) bool {
			return strings.HasPrefix(e.Name, "TRAEFIK_") || e.Name == "XDG_CONFIG_HOME"
		}) ||
		slices.ContainsFunc(k.VolumeMounts, func(m struct{ MountPath string }) bool {
			return m.MountPath == "/" || m.MountPath == "/etc" || strings.HasPrefix(m.MountPath, "/etc/traefik")
		})
	if elsewhere {
		return nil, nil
	}
	facts := []string{"Traefik takes its install configuration from one place: a file, its start options or its environment. Here it's the start options above, so a provider or an entry point that isn't among them isn't on. " +
		"No configuration file is named or mounted and no TRAEFIK_ variable is set. The image itself wasn't searched for a file"}
	if !has("--providers.kubernetescrd") || has("--providers.file") {
		return facts, nil
	}
	found, err := seen.dynamic(ctx, c, kubeContext)
	if err != nil {
		return facts, fmt.Errorf("Traefik's middlewares couldn't be read: %w", err) //nolint:staticcheck // it's a name
	}
	return append(facts, found), nil
}

var errNoMap = errors.New("there's no such ConfigMap")

// asked remembers what was read, as several containers share it.
type asked struct {
	maps        map[string]map[string]string
	mapErrors   map[string]error
	middlewares *string
	failed      error
}

func (a *asked) configMap(ctx context.Context, c Clusters, kubeContext, namespace, name string) (map[string]string, error) {
	id := namespace + "/" + name
	if data, ok := a.maps[id]; ok {
		return data, a.mapErrors[id]
	}
	if a.maps == nil {
		a.maps, a.mapErrors = map[string]map[string]string{}, map[string]error{}
	}
	b, err := c.run(ctx, kubeContext, "get", "configmap", name, "--namespace", namespace, "--output=json")
	var m struct{ Data map[string]string }
	if err == nil {
		err = json.Unmarshal(b, &m)
	} else if strings.Contains(err.Error(), "NotFound") {
		err = errNoMap
	}
	a.maps[id], a.mapErrors[id] = m.Data, err
	return m.Data, err
}

// dynamic gives the kinds of middleware and TCP route in the whole cluster. Which Traefik uses
// which isn't worked out, so it may name some that this one doesn't.
func (a *asked) dynamic(ctx context.Context, c Clusters, kubeContext string) (string, error) {
	if a.middlewares != nil || a.failed != nil {
		return *cmp.Or(a.middlewares, new(string)), a.failed
	}
	var all []object
	for _, kind := range []string{"middlewares.traefik.io", "ingressroutetcps.traefik.io"} {
		var found []object
		if found, a.failed = c.list(ctx, kubeContext, kind); a.failed != nil {
			return "", a.failed
		}
		all = append(all, found...)
	}
	kinds, tcp, tls := map[string]bool{}, 0, 0
	for _, o := range all {
		var spec map[string]json.RawMessage
		if a.failed = json.Unmarshal(o.Spec, &spec); a.failed != nil {
			return "", a.failed
		}
		switch o.Kind {
		case "Middleware":
			for k := range spec {
				kinds[k] = true
			}
		case "IngressRouteTCP":
			tcp++
			if _, ok := spec["tls"]; ok {
				tls++
			}
		}
	}
	text := "The Middleware objects in the cluster are of these kinds and no others: " + cmp.Or(strings.Join(slices.Sorted(maps.Keys(kinds)), ", "), "there are none") +
		fmt.Sprintf(". It has %d TCP routes (IngressRouteTCP), of which %d set tls", tcp, tls)
	a.middlewares = &text
	return text, nil
}

// stamp changes when any of the settings do. A verdict that rests on an option being off has
// to be reached again when it's turned on.
func stamp(facts []string) string {
	if len(facts) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(facts, "\n")))
	return hex.EncodeToString(sum[:4])
}
