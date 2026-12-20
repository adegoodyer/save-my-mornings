package collect

import (
	"os"
	"strings"
	"testing"
)

func TestReadCorefile(t *testing.T) {
	const plain = `.:53 {
    errors # comments don't count
    health {
        lameduck 5s
    }
    kubernetes secret.zone.example in-addr.arpa {
        pods insecure
    }
    forward . 192.0.2.1 {
        max_concurrent 1000
    }
}
`
	got := readCorefile(plain)
	if want := "CoreDNS's Corefile was read. It answers over: plain DNS. It uses these plugins and no others: errors, forward, health, kubernetes"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	got = readCorefile("(common) {\n  cache\n}\ntls://secret.example:853 https://secret.example {\n  import common\n  import /etc/coredns/custom/*.override\n  quic\n}\n")
	for _, want := range []string{"imports other files that weren't", "over: https, tls.", "maybe others: cache, quic"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "no others") {
		t.Errorf("got %s", got)
	}
}

const argocd = `
*" get configmap argocd-cm --namespace gitops "*) echo '{"data":{"statusbadge.enabled":"false","kustomize.buildOptions.v5":"--enable-helm","oidc.config":"clientSecret: hunter2","extension.config.metrics":"url: http://private.example","url":"https://argo.private.example","admin.enabled":""}}' ;;
`

// settingsFacts reads a cluster with one pod, which runs an image.
func settingsFacts(t *testing.T, answers, spec string) (Inventory, []string, string) {
	t.Helper()
	k, log := cluster(t, answers+`
*" get pods,"*) echo '{"items":[{"kind":"Pod","metadata":{"namespace":"gitops","name":"one"},"spec":`+spec+`,"status":{"phase":"Running"}}]}' ;;
*" get sbomreports."*|*" get ingressroutes."*) echo '{"items":[]}' ;;
*" get configmap "*) echo 'Error from server (NotFound): configmaps not found' >&2; exit 1 ;;
`)
	c, err := k.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	asked, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return c.Systems[0], c.Gaps, string(asked)
}

func says(i Inventory) string {
	var out []string
	for _, f := range i.Context {
		if f.Kind == "setting" {
			out = append(out, f.Text)
		}
	}
	return strings.Join(out, "\n")
}

func TestKnownSettings(t *testing.T) {
	image := func(name string) string {
		return `{"containers":[{"name":"a","image":"` + name + `"},{"name":"b","image":"` + name + `"}]}`
	}
	i, gaps, asked := settingsFacts(t, argocd, image("quay.io/argoproj/argocd:v3.6.6"))
	got := says(i)
	for _, want := range []string{
		"Argo CD keeps these settings in the ConfigMap argocd-cm, which was read. Set there: admin.enabled is empty, extension.config.metrics is set, kustomize.buildOptions.v5 is --enable-helm, oidc.config is set, statusbadge.enabled is false. Not set there: ",
		"exec.enabled", "ConfigMap argocd-cmd-params-cm, which was read. Not set there: ", "server.enable.proxy.extension", "nothing is known about a setting that isn't named",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	for _, private := range []string{"hunter2", "private.example", "clientSecret"} {
		if strings.Contains(got, private) {
			t.Errorf("%q got out:\n%s", private, got)
		}
	}
	if len(gaps) != 0 || i.Settings == "" || strings.Count(asked, "argocd-cm ") != 1 || strings.Contains(strings.ToLower(asked), "secret") {
		t.Errorf("gaps %q, stamp %q, asked:\n%s", gaps, i.Settings, asked)
	}
	on, _, _ := settingsFacts(t, strings.Replace(argocd, `"false"`, `"true"`, 1), image("quay.io/argoproj/argocd:v3.6.6"))
	if on.Settings == i.Settings {
		t.Error("the stamp is the same with an option turned on")
	}

	// no ConfigMap of that name, so it isn't set up in the usual way and nothing is claimed
	if i, gaps, _ := settingsFacts(t, "", image("quay.io/argoproj/argocd:v3.6.6")); says(i) != "" || len(gaps) != 0 || i.Settings != "" {
		t.Errorf("with none: %q, %q", says(i), gaps)
	}
	// not being allowed to is a gap and never "not set"
	i, gaps, _ = settingsFacts(t, `*" get configmap "*) echo 'Error from server (Forbidden): not allowed' >&2; exit 1 ;;`, image("quay.io/argoproj/argocd:v3.6.6"))
	if says(i) != "" || len(gaps) != 1 || !strings.Contains(gaps[0], "Argo CD's settings couldn't be read") {
		t.Errorf("forbidden: %q, %q", says(i), gaps)
	}
	// something that only has it in its name
	if i, _, asked := settingsFacts(t, argocd, image("acme/argocd-exporter:1")); says(i) != "" || strings.Contains(asked, "configmap") {
		t.Errorf("another program: %q\n%s", says(i), asked)
	}
}

func TestTraefiksStartOptions(t *testing.T) {
	const middlewares = `
*" get middlewares."*) echo '{"items":[{"kind":"Middleware","spec":{"headers":{"customRequestHeaders":{"X-Key":"hunter2"}}}},{"kind":"Middleware","spec":{"compress":{}}}]}' ;;
*" get ingressroutetcps."*) echo '{"items":[{"kind":"IngressRouteTCP","spec":{"tls":{"secretName":"x"}}},{"kind":"IngressRouteTCP","spec":{}}]}' ;;
`
	const all, kinds = "a provider or an entry point that isn't among them isn't on", "are of these kinds and no others: compress, headers. It has 2 TCP routes (IngressRouteTCP), of which 1 set tls"
	for _, tt := range []struct {
		name, more string
		want       []string
	}{
		{"all there is", `"args":["--providers.kubernetescrd","--log.level=INFO"]`, []string{all, kinds}},
		{"without its own kinds of route", `"args":["--providers.kubernetesingress"]`, []string{all}},
		{"and a file for those", `"args":["--providers.kubernetescrd","--providers.file.directory=/d"]`, []string{all}},
		{"a file is named", `"args":["--configFile=/x.yml","--providers.kubernetescrd"]`, nil},
		{"one may be mounted", `"args":["--providers.kubernetescrd"],"volumeMounts":[{"mountPath":"/etc/traefik"}]`, nil},
		{"a variable", `"args":["--providers.kubernetescrd"],"env":[{"name":"TRAEFIK_PROVIDERS_FILE_DIRECTORY","value":"x"}]`, nil},
		{"variables from elsewhere", `"args":["--providers.kubernetescrd"],"envFrom":[{"configMapRef":{"name":"x"}}]`, nil},
		{"no options at all", `"args":[]`, nil},
	} {
		i, gaps, _ := settingsFacts(t, middlewares, `{"containers":[{"name":"a","image":"docker.io/traefik:v3.8.2",`+tt.more+`}]}`)
		got := says(i)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", tt.name, w, got)
			}
		}
		if len(tt.want) == 0 && got != "" || len(tt.want) == 1 && strings.Contains(got, "Middleware") || strings.Contains(got, "hunter2") || len(gaps) != 0 {
			t.Errorf("%s: gaps %q, got:\n%s", tt.name, gaps, got)
		}
	}
}
