package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// inImages are other places where container images keep the settings of the programs in settingFiles.
var inImages = map[string]string{
	"apache":     "/usr/local/apache2/conf/httpd.conf /usr/local/apache2/conf/*/*.conf /opt/bitnami/apache/conf/*.conf /opt/bitnami/apache/conf/*/*.conf",
	"haproxy":    "/usr/local/etc/haproxy/*.cfg",
	"mysql":      "/opt/bitnami/mysql/conf/*.cnf /opt/bitnami/mariadb/conf/*.cnf",
	"nginx":      "/opt/bitnami/nginx/conf/*.conf /opt/bitnami/nginx/conf/*/*.conf",
	"php":        "/usr/local/etc/php/conf.d/*.ini /usr/local/etc/php-fpm.d/*.conf",
	"postgresql": "/etc/postgresql/*.conf /opt/bitnami/postgresql/conf/*.conf",
	"redis":      "/usr/local/etc/redis/*.conf /usr/local/etc/valkey/*.conf /opt/bitnami/redis/etc/*.conf /opt/bitnami/redis/mounted-etc/*.conf",
}

const (
	inContainer = ", container "
	fromImage   = "in container image "
)

// ContainerIn takes the name of a system apart, such as "shop: default/web, container nginx". It says
// no for anything but a container in a cluster.
func ContainerIn(system string) (cluster, container string, ok bool) {
	cluster, container, ok = strings.Cut(system, ": ")
	where, _, named := strings.Cut(container, inContainer)
	return cluster, container, ok && named && strings.Count(where, "/") == 1
}

// Found is a setting that was read in a cluster.
type Found struct {
	Fact  assess.Fact
	Image string   // what the container runs, as the facts about it say it
	From  []string // the ConfigMaps and Secrets that were read
}

// ImageOf is what a system's facts say it runs, to tell whether an answer is about the same one.
func ImageOf(facts []assess.Fact) string {
	for _, f := range facts {
		if _, image, ok := strings.Cut(f.Text, fromImage); ok && f.Kind == "os" {
			return image
		}
	}
	return ""
}

// Setting reads one setting of a container's program from the ConfigMaps and Secrets that are mounted
// where the program keeps its settings. It uses the access of whoever runs it and is the only thing
// that ever asks for a Secret, so nothing calls it before they've said yes. Other volumes aren't read.
func (c Clusters) Setting(ctx context.Context, kubeContext, container string, s Setting) (Found, error) {
	if _, err := ParseSetting(s.Program + " " + s.Name); err != nil {
		return Found{}, err
	}
	if kubeContext == "" || strings.HasPrefix(kubeContext, "-") {
		return Found{}, fmt.Errorf("%q isn't a kubeconfig context", kubeContext)
	}
	namespace, _, _ := strings.Cut(container, "/")
	if !kubeName.MatchString(namespace) {
		return Found{}, fmt.Errorf("%q isn't a container in a cluster", container)
	}
	k := kubectl{c, kubeContext}
	b, err := k.run(ctx, "get", "pods", "--namespace", namespace, "--output=json")
	if err != nil {
		return Found{}, err
	}
	var l struct{ Items []pod }
	var raw struct{ Items []struct{ Metadata meta } }
	if err := errors.Join(json.Unmarshal(b, &l), json.Unmarshal(b, &raw)); err != nil {
		return Found{}, fmt.Errorf("kubectl's answer: %w", err)
	}
	for i := range l.Items {
		l.Items[i].meta = raw.Items[i].Metadata
	}
	pods, containers := podsOf(l.Items, container)
	if len(pods) == 0 {
		return Found{}, fmt.Errorf("%s isn't running in the cluster that the context %s reaches", container, kubeContext)
	}

	out := Found{Image: redact(publicName(containers[0].Image))}
	files, whole := map[string]string{}, []string{}
	for i, p := range pods {
		if err := k.mounted(ctx, p, containers[i], s.Program, files, &whole, &out.From); err != nil {
			return Found{}, err
		}
	}
	if len(files) == 0 {
		return Found{}, fmt.Errorf("no ConfigMap or Secret is mounted where %s keeps its settings, so whether %s is set isn't known. It may be built into the image or given when it starts", s.Program, s.Name)
	}
	if out.Fact, err = s.fact(s.in(files)); err != nil {
		return Found{}, err
	}
	out.Fact.Text = strings.TrimRight(out.Fact.Text, ";,") + ". That's from the files that the cluster mounts"
	if len(whole) > 0 {
		slices.Sort(whole)
		out.Fact.Text += ", which are all there is in " + strings.Join(slices.Compact(whole), " and ")
	}
	out.Fact.Text += ". Files that are built into the image and options that it's started with weren't read"
	slices.Sort(out.From)
	out.From = slices.Compact(out.From)
	return out, nil
}

var kubeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// podsOf finds the pods and containers that a system's name stands for. They're named in the same way
// as in a report, so that two versions that run side by side aren't taken for each other.
func podsOf(all []pod, name string) (pods []pod, containers []container) {
	var c Cluster
	for _, p := range all {
		if p.Status.Phase != "Running" {
			continue
		}
		owner, _ := p.called()
		for _, k := range slices.Concat(p.Spec.Containers, p.Spec.InitContainers) {
			id := ""
			for _, s := range slices.Concat(p.Status.ContainerStatuses, p.Status.InitContainerStatuses) {
				if s.Name == k.Name {
					id = s.ImageID
				}
			}
			pods, containers = append(pods, p), append(containers, k)
			c.Systems = append(c.Systems, Inventory{Name: p.Namespace + "/" + owner + inContainer + k.Name, runs: RunningImage{Name: k.Image, Digest: digestOf(id)}})
		}
	}
	// replicas of one image are one system, so only different ones are told apart
	names := map[sameSystem]string{}
	var once Cluster
	for _, s := range c.Systems {
		if key := (sameSystem{s.Name, s.runs}); names[key] == "" {
			names[key] = s.Name
			once.Systems = append(once.Systems, s)
		}
	}
	keys := make([]sameSystem, len(once.Systems))
	for i, s := range once.Systems {
		keys[i] = sameSystem{s.Name, s.runs}
	}
	once.TellApart()
	for i, s := range once.Systems {
		names[keys[i]] = s.Name
	}
	var ps []pod
	var ks []container
	for i, s := range c.Systems {
		if names[sameSystem{s.Name, s.runs}] == name {
			ps, ks = append(ps, pods[i]), append(ks, containers[i])
		}
	}
	return ps, ks
}

// sameSystem is what makes two containers the same system.
type sameSystem struct {
	name string
	runs RunningImage
}

// mounted adds the settings files that a container has from ConfigMaps and Secrets. Only those that
// are mounted where the program keeps its settings are asked for, so a certificate's key isn't.
func (k kubectl) mounted(ctx context.Context, p pod, c container, program string, files map[string]string, whole, from *[]string) error {
	patterns := strings.Fields(settingFiles[program] + " " + inImages[program])
	for _, word := range strings.FieldsFunc(strings.Join(slices.Concat(c.Command, c.Args), " "), func(r rune) bool { return r == ' ' || r == '=' }) {
		if path.IsAbs(word) && slices.Contains([]string{".conf", ".cfg", ".cnf", ".ini"}, path.Ext(word)) && !strings.ContainsAny(word, "*?[\\") {
			patterns = append(patterns, path.Clean(word))
		}
	}
	keeps := func(file string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool { ok, _ := path.Match(p, file); return ok })
	}
	folder := func(dir string) bool {
		return slices.ContainsFunc(patterns, func(p string) bool { ok, _ := path.Match(path.Dir(p), dir); return ok })
	}
	for _, m := range c.VolumeMounts {
		at := path.Clean(m.MountPath)
		for _, v := range p.Spec.Volumes {
			if v.Name != m.Name {
				continue
			}
			for _, h := range v.holds() {
				// where a key's file ends up, if it does
				place := func(file string) (string, bool) {
					if m.SubPath == "" {
						return path.Join(at, file), true
					}
					rest, ok := strings.CutPrefix("/"+path.Clean(file)+"/", "/"+path.Clean(m.SubPath)+"/")
					return path.Join(at, rest), ok
				}
				wanted := m.SubPath == "" && len(h.Items) == 0 && folder(at) || m.SubPath != "" && len(h.Items) == 0 && keeps(at)
				for _, i := range h.Items {
					file, ok := place(i.Path)
					wanted = wanted || ok && keeps(file)
				}
				if !wanted {
					continue
				}
				data, err := k.data(ctx, h.kind, p.Namespace, h.name)
				if err != nil {
					return err
				}
				*from = append(*from, h.kind+" "+h.name)
				paths := map[string]string{}
				if len(h.Items) == 0 {
					for key := range data {
						paths[key] = key
					}
				}
				for _, i := range h.Items {
					paths[i.Key] = i.Path
				}
				for key, file := range paths {
					text, there := data[key]
					if file, ok := place(file); ok && there && keeps(file) {
						if old, twice := files[file]; twice && old != text {
							text = old + "\n" + text // another pod of it has other settings
						}
						files[file] = text
					}
				}
				if m.SubPath == "" && folder(at) {
					*whole = append(*whole, at)
				}
			}
		}
	}
	return nil
}

type holding struct {
	held
	kind, name string
}

func (v volume) holds() []holding {
	var out []holding
	add := func(kind string, h *held) {
		if h != nil {
			out = append(out, holding{*h, kind, cmp.Or(h.SecretName, h.Name)})
		}
	}
	add("configmap", v.ConfigMap)
	add("secret", v.Secret)
	if v.Projected != nil {
		for _, s := range v.Projected.Sources {
			add("configmap", s.ConfigMap)
			add("secret", s.Secret)
		}
	}
	return out
}

func (k kubectl) data(ctx context.Context, kind, namespace, name string) (map[string]string, error) {
	b, err := k.run(ctx, "get", kind, name, "--namespace", namespace, "--output=json")
	if err != nil {
		return nil, fmt.Errorf("the %s %s couldn't be read: %w", map[string]string{"configmap": "ConfigMap", "secret": "Secret"}[kind], name, err)
	}
	out := map[string]string{}
	if kind == "configmap" {
		var m struct{ Data map[string]string }
		err = json.Unmarshal(b, &m)
		return m.Data, err
	}
	var m struct{ Data map[string][]byte } // which is base64
	if json.Unmarshal(b, &m) != nil {
		return nil, fmt.Errorf("the Secret %s couldn't be read", name) // the error could quote it
	}
	for key, v := range m.Data {
		out[key] = string(v)
	}
	return out, nil
}

var includes = regexp.MustCompile(`(?i)^\s*(include|includeoptional|!includedir?)[\s=]`)

// in gives what script prints on a machine, for files that are already here.
func (s Setting) in(files map[string]string) string {
	line := regexp.MustCompile(`(?i)^\s*` + regexp.QuoteMeta(s.Name) + `([\s=:]|$)`)
	// such as server { listen 443 quic; } on one line
	inner := regexp.MustCompile(`(?i)[{;]\s*(` + regexp.QuoteMeta(s.Name) + `(?:[\s=:][^;}]*|$))`)
	var out strings.Builder
	for _, file := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(&out, "@read %s\n", file)
		for l := range strings.Lines(files[file]) {
			l = strings.TrimSpace(l)
			if line.MatchString(l) {
				fmt.Fprintln(&out, l)
			} else if !strings.HasPrefix(l, "#") {
				for _, m := range inner.FindAllStringSubmatch(l, -1) {
					fmt.Fprintln(&out, m[1])
				}
			}
			if includes.MatchString(l) {
				fmt.Fprintln(&out, "@include "+l)
			}
		}
	}
	return out.String() + "@end\n"
}
