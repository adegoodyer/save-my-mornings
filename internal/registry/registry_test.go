package registry

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Nothing here may reach the real clouds: a proxy that isn't there stops whatever isn't for this machine.
func TestMain(m *testing.M) {
	for _, v := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		_ = os.Setenv(v, "http://127.0.0.1:1")
	}
	for _, v := range []string{"NO_PROXY", "no_proxy"} {
		_ = os.Unsetenv(v)
	}
	os.Exit(m.Run())
}

// alone makes sure that nothing on the machine running the tests can give a login.
func alone(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for k, v := range map[string]string{
		"DOCKER_CONFIG": dir, "HOME": dir, "AWS_EC2_METADATA_DISABLED": "true", "AWS_CONFIG_FILE": "/none", "AWS_SHARED_CREDENTIALS_FILE": "/none",
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_PROFILE": "", "AWS_ROLE_ARN": "", "AWS_WEB_IDENTITY_TOKEN_FILE": "",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "", "AWS_ENDPOINT_URL": "",
		"AZURE_CLIENT_ID": "", "AZURE_TENANT_ID": "", "AZURE_FEDERATED_TOKEN_FILE": "", "AZURE_AUTHORITY_HOST": "",
	} {
		t.Setenv(k, v)
	}
}

const ecrHost = "111122223333.dkr.ecr.eu-west-2.amazonaws.com"

func TestOnlyTheCloudsOwnAddresses(t *testing.T) {
	for host, want := range map[string]string{
		ecrHost:                                 "aws",
		"111122223333.dkr-ecr.eu-west-2.on.aws": "aws",
		"111122223333.dkr.ecr-fips.us-gov-west-1.amazonaws.com": "aws",
		"111122223333.dkr.ecr.cn-north-1.amazonaws.com.cn":      "aws",
		"gcr.io": "google", "eu.gcr.io": "google", "europe-west2-docker.pkg.dev": "google",
		"acme.azurecr.io": "azure", "acme.uksouth.data.azurecr.io": "", "acme.azurecr.cn": "azure",
		"docker.io": "", "ghcr.io": "", "public.ecr.aws": "", "harbor.example.com": "",
		ecrHost + ".example.com": "", "gcr.io.example.com": "", "notgcr.io": "", "evil.pkg.dev.example.com": "", "acme.azurecr.io.example.com": "",
		"example.com#.azurecr.io": "", "evil/x.gcr.io": "", "acme.azurecr.io:8443": "", "azurecr.io": "", "111122223333xdkr.ecr.eu-west-2.amazonaws.com": "",
	} {
		got := ""
		switch {
		case amazon.MatchString(host):
			got = "aws"
		case google.MatchString(host):
			got = "google"
		case azure.MatchString(host):
			got = "azure"
		}
		if got != want {
			t.Errorf("%s: %q, not %q", host, got, want)
		}
	}
}

func TestHost(t *testing.T) {
	for image, want := range map[string]string{
		"nginx": "docker.io", "nginx:1.29": "docker.io", "acme/shop": "docker.io", "gcr.io/a/b@sha256:aa": "gcr.io",
		"localhost/x": "localhost", "registry:5000/x": "registry:5000", "Acme.azurecr.io/x:1": "acme.azurecr.io",
	} {
		if got := Host(image); got != want {
			t.Errorf("%s: %q, not %q", image, got, want)
		}
	}
}

func TestNoIdentityIsNotAnError(t *testing.T) {
	alone(t)
	l := &Logins{metadata: "http://127.0.0.1:1"}
	for _, host := range []string{ecrHost, "gcr.io", "acme.azurecr.io", "ghcr.io"} {
		if login, err := l.For(t.Context(), host); login != nil || err != nil {
			t.Errorf("%s: %v, %v", host, login, err)
		}
	}
}

func TestAmazon(t *testing.T) {
	alone(t)
	asked := 0
	var ends time.Duration
	// EKS Pod Identity's agent, which gives a pod its key and the service that gives the login
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/credentials" {
			if auth := r.Header.Get("Authorization"); auth != "proof" {
				t.Errorf("the agent was shown %q", auth)
			}
			fmt.Fprint(w, `{"AccessKeyId":"KEY","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}`)
			return
		}
		if target := r.Header.Get("X-Amz-Target"); !strings.HasSuffix(target, ".GetAuthorizationToken") {
			t.Errorf("asked for %q", target)
		}
		asked++
		if auth := r.Header.Get("Authorization"); !strings.Contains(auth, "Credential=KEY/") || !strings.Contains(auth, "/eu-west-2/ecr/") {
			t.Errorf("signed as %q", auth)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d}]}`, base64.StdEncoding.EncodeToString([]byte("AWS:pass:word")), time.Now().Add(ends).Unix())
	}))
	defer s.Close()
	proof := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(proof, []byte("proof"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ENDPOINT_URL", s.URL)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", s.URL+"/v1/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", proof)
	l := &Logins{}
	for _, c := range []struct {
		ends  time.Duration
		asked int
	}{{time.Minute, 1}, {12 * time.Hour, 2}, {12 * time.Hour, 2}} { // one that's about to end isn't used again
		ends = c.ends
		login, err := l.For(t.Context(), ecrHost)
		if err != nil || login == nil || *login != (Login{"AWS", "pass:word"}) {
			t.Fatalf("%v, %v", login, err)
		}
		if asked != c.asked {
			t.Errorf("asked %d times, not %d", asked, c.asked)
		}
	}
}

func TestAnIdentityThatDoesntWorkIsAnError(t *testing.T) {
	alone(t)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/pull")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/none")
	if login, err := (&Logins{}).For(t.Context(), ecrHost); login != nil || err == nil || !strings.HasPrefix(err.Error(), "AWS gave no login: ") {
		t.Errorf("%v, %v", login, err)
	}
}

func TestGoogle(t *testing.T) {
	alone(t)
	google := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
			t.Errorf("asked for %s with %v", r.URL, r.Header)
		}
		if google {
			w.Header().Set("Metadata-Flavor", "Google")
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3599,"token_type":"Bearer"}`)
	}))
	defer s.Close()
	if login, err := (&Logins{metadata: s.URL}).For(t.Context(), "europe-west2-docker.pkg.dev"); err != nil || login == nil || *login != (Login{"oauth2accesstoken", "tok"}) {
		t.Errorf("%v, %v", login, err)
	}
	google = false // something else that answers at that address
	if login, err := (&Logins{metadata: s.URL}).For(t.Context(), "gcr.io"); login != nil || err != nil {
		t.Errorf("%v, %v", login, err)
	}
}

func TestAzure(t *testing.T) {
	alone(t)
	status, location := http.StatusOK, ""
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	defer s.Close()
	mux.HandleFunc("POST /tenant/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "id" || r.FormValue("client_assertion") != "proof" || r.FormValue("grant_type") != "client_credentials" {
			t.Errorf("asked with %v", r.Form)
		}
		fmt.Fprint(w, `{"access_token":"entra"}`)
	})
	mux.HandleFunc("POST /oauth2/exchange", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "acme.azurecr.io" || r.FormValue("service") != "acme.azurecr.io" || r.FormValue("access_token") != "entra" || r.FormValue("tenant") != "tenant" {
			t.Errorf("%s was asked with %v", r.Host, r.Form)
		}
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			fmt.Fprint(w, `{"refresh_token":"refresh"}`)
		} else {
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"entra"}`)
		}
	})
	mux.HandleFunc("/stolen", func(http.ResponseWriter, *http.Request) { t.Error("the token was sent on") })
	proof := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(proof, []byte("proof\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AZURE_CLIENT_ID", "id")
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", proof)
	t.Setenv("AZURE_AUTHORITY_HOST", s.URL+"/")
	fresh := func() *Logins {
		return &Logins{scheme: "http", client: &http.Client{Transport: toServer{strings.TrimPrefix(s.URL, "http://")}}}
	}
	if login, err := fresh().For(t.Context(), "acme.azurecr.io"); err != nil || login == nil || *login != (Login{"00000000-0000-0000-0000-000000000000", "refresh"}) {
		t.Errorf("%v, %v", login, err)
	}
	for _, c := range []struct {
		status   int
		location string
	}{{http.StatusUnauthorized, ""}, {http.StatusTemporaryRedirect, s.URL + "/stolen"}} {
		status, location = c.status, c.location
		login, err := fresh().For(t.Context(), "acme.azurecr.io")
		if login != nil || err == nil || !strings.Contains(err.Error(), "invalid_grant") || strings.Contains(err.Error(), "entra") {
			t.Errorf("%v, %v", login, err)
		}
	}
}

// toServer sends every request to the test's server, whatever address it's for.
type toServer struct{ addr string }

func (s toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host, r.URL.Host = r.URL.Host, s.addr
	return http.DefaultTransport.RoundTrip(r)
}

func TestALoginInDockersFileComesFirst(t *testing.T) {
	alone(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3599}`)
	}))
	defer s.Close()
	for file, want := range map[string]bool{ // whether the cloud is asked
		`{"auths":{"gcr.io":{"auth":"eDp5"}}}`:             false,
		`{"auths":{"https://gcr.io/v2/":{"auth":"eDp5"}}}`: false,
		`{"credHelpers":{"gcr.io":"gcloud"}}`:              false,
		`{"auths":{"ghcr.io":{"auth":"eDp5"}}}`:            true,
		`not JSON`:                                         true,
	} {
		if err := os.WriteFile(filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		if login, err := (&Logins{metadata: s.URL}).For(t.Context(), "gcr.io"); err != nil || (login != nil) != want {
			t.Errorf("%s: %v, %v", file, login, err)
		}
	}
}
