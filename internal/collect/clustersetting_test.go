package collect

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

const podsJSON = `{"items":[
{"metadata":{"name":"wiki-6d5f-abcde","namespace":"docs","labels":{"pod-template-hash":"6d5f"},"ownerReferences":[{"kind":"ReplicaSet","name":"wiki-6d5f"}]},
 "spec":{"containers":[{"name":"nginx","image":"nginx:1.28.0","volumeMounts":[{"name":"conf","mountPath":"/etc/nginx/conf.d"},{"name":"tls","mountPath":"/etc/nginx/tls"},{"name":"main","mountPath":"/etc/nginx/nginx.conf","subPath":"nginx.conf"},{"name":"work","mountPath":"/tmp"}]},
  {"name":"cache","image":"registry.example.com/redis:8","args":["redis-server","/config/cache.conf","--tls-key-file=/certs/tls.key"],"volumeMounts":[{"name":"all","mountPath":"/config"},{"name":"tls","mountPath":"/certs"}]},
  {"name":"bare","image":"nginx:1.28.0"}],
  "volumes":[{"name":"conf","secret":{"secretName":"wiki-conf"}},{"name":"tls","secret":{"secretName":"wiki-tls"}},{"name":"main","configMap":{"name":"wiki-main"}},{"name":"work","emptyDir":{}},
   {"name":"all","projected":{"sources":[{"secret":{"name":"cache","items":[{"key":"c","path":"cache.conf"}]}},{"serviceAccountToken":{"path":"token"}}]}}]},
 "status":{"phase":"Running","containerStatuses":[{"name":"nginx","imageID":"x@sha256:aa"}]}},
{"metadata":{"name":"wiki-old-1","namespace":"docs","ownerReferences":[{"kind":"StatefulSet","name":"old"}]},"spec":{"containers":[{"name":"nginx","image":"nginx:1.20"}]},"status":{"phase":"Failed"}}
]}`

func held64(data map[string]string) string {
	out := map[string]string{}
	for k, v := range data {
		out[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	b, _ := json.Marshal(map[string]any{"data": out})
	return string(b)
}

// aWiki is a cluster whose settings are in Secrets and ConfigMaps.
func aWiki(t *testing.T, conf string) (Clusters, func() string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("pods", podsJSON)
	write("conf", held64(map[string]string{"wiki.conf": conf, "notes.txt": "listen 1 quic;"}))
	main, _ := json.Marshal(map[string]any{"data": map[string]string{"nginx.conf": "events {}\nhttp {\n  include /etc/nginx/conf.d/*.conf;\n}\n"}})
	write("main", string(main))
	write("cache", held64(map[string]string{"c": "port 0\nrequirepass hunter2\n", "other": "port 1\n"}))
	c, log := cluster(t, `*"--namespace docs"*" get "*|*" get pods --namespace docs "*) cat '`+dir+`/pods' ;;
*" get pods --namespace "*) echo '{"items":[]}' ;;
*" get secret wiki-conf "*) cat '`+dir+`/conf' ;;
*" get secret cache "*) cat '`+dir+`/cache' ;;
*" get configmap wiki-main "*) cat '`+dir+`/main' ;;
*" get secret "*) echo "Error from server (Forbidden): secrets is forbidden" >&2; exit 1 ;;`)
	return c, func() string { b, _ := os.ReadFile(log); return string(b) }
}

func TestASettingFromASecret(t *testing.T) {
	c, log := aWiki(t, "server {\n  # listen 443 quic;\n  listen 443 ssl;\n  proxy_set_header Authorization \"Basic hunter2\";\n}\nserver { listen 80; root /x; }\n")
	f, err := c.Setting(t.Context(), "example", "docs/wiki, container nginx", Setting{"nginx", "listen"})
	if err != nil {
		t.Fatal(err)
	}
	if f.Fact.Kind != "setting" || f.Image != "nginx:1.28.0" || strings.Join(f.From, ", ") != "configmap wiki-main, secret wiki-conf" {
		t.Errorf("%+v", f)
	}
	saysOf(t, f.Fact.Text, "nginx's settings have: listen 443 ssl; | listen 80. That's from the files that the cluster mounts, which are all there is in /etc/nginx/conf.d. Files that are built")
	for _, no := range []string{"quic", "hunter2", "root", "server"} {
		if strings.Contains(f.Fact.Text, no) {
			t.Errorf("%q is in %q", no, f.Fact.Text)
		}
	}
	// the certificate's key isn't a setting, so it isn't even asked for
	if strings.Contains(log(), "wiki-tls") {
		t.Errorf("it read a Secret that it had no need for:\n%s", log())
	}

	// a file that the program is started with, which isn't in a usual place
	f, err = c.Setting(t.Context(), "example", "docs/wiki, container cache", Setting{"redis", "port"})
	if err != nil {
		t.Fatal(err)
	}
	saysOf(t, f.Fact.Text, "redis's settings have: port 0.")
	if f.Image != "redis:8, from a private registry" || strings.Contains(f.Fact.Text, "hunter2") || strings.Contains(log(), "wiki-tls") {
		t.Errorf("%+v\n%s", f, log())
	}
}

// What isn't there is never said to be off without saying where it was looked for.
func TestASettingThatIsntThere(t *testing.T) {
	c, _ := aWiki(t, "server { root /x; }\n")
	f, err := c.Setting(t.Context(), "example", "docs/wiki, container nginx", Setting{"nginx", "listen"})
	if err != nil {
		t.Fatal(err)
	}
	saysOf(t, f.Fact.Text, "listen isn't set in /etc/nginx/conf.d/wiki.conf, /etc/nginx/nginx.conf")
	saysOf(t, f.Fact.Text, "Files that are built into the image and options that it's started with weren't read")
	for _, tt := range []struct {
		context, container string
		s                  Setting
		want               string
	}{
		{"example", "docs/wiki, container bare", Setting{"nginx", "listen"}, "no ConfigMap or Secret is mounted where nginx keeps its settings"},
		{"example", "docs/old, container nginx", Setting{"nginx", "listen"}, "isn't running in the cluster that the context example reaches"},
		{"example", "shop/wiki, container nginx", Setting{"nginx", "listen"}, "isn't running"},
		{"example", "--all-namespaces/x, container nginx", Setting{"nginx", "listen"}, "isn't a container"},
		{"--server=x", "docs/wiki, container nginx", Setting{"nginx", "listen"}, "isn't a kubeconfig context"},
		{"example", "docs/wiki, container nginx", Setting{"nginx", "ssl_password_file"}, "could hold a password"},
		{"example", "docs/wiki, container nginx", Setting{"vault", "listen"}, "can't read the settings"},
	} {
		if _, err := c.Setting(t.Context(), tt.context, tt.container, tt.s); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s in %s: %v, want %q", tt.container, tt.context, err, tt.want)
		}
	}
}

// Two versions that run side by side have settings of their own.
func TestASettingOfTheRightVersion(t *testing.T) {
	pods := []pod{}
	for _, v := range []string{"1.28.0", "1.30.2", "1.30.2"} {
		p := pod{meta: meta{Name: "web-" + v, Namespace: "shop", OwnerReferences: []struct{ Kind, Name string }{{"StatefulSet", "web"}}}}
		p.Spec.Containers = []container{{Name: "nginx", Image: "nginx:" + v}}
		p.Status.Phase = "Running"
		pods = append(pods, p)
	}
	for name, want := range map[string][]string{"shop/web, container nginx": {"nginx:1.30.2", "nginx:1.30.2"}, "shop/web, container nginx (nginx:1.28.0)": {"nginx:1.28.0"}, "shop/web, container x": nil} {
		_, ks := podsOf(pods, name)
		var got []string
		for _, k := range ks {
			got = append(got, k.Image)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestWhichSystemsAreContainers(t *testing.T) {
	for system, want := range map[string]bool{
		"shop: default/web, container nginx": true, "shop: default/web, container nginx (nginx:1.28.0)": true, "shop: nodes, Example OS, amd64": false,
		"shop: control plane": false, "web1": false, "web1: uptime-kuma": false, "default/web, container nginx": false,
	} {
		if _, _, ok := ContainerIn(system); ok != want {
			t.Errorf("%s: %t", system, ok)
		}
	}
}
