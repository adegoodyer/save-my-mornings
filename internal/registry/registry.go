// Package registry gets a login for a private image registry from the cloud it belongs to, with the
// identity that the cloud gives a pod. Those logins only last for hours, so they can't be kept in a
// file. A login is only ever fetched for the cloud's own addresses.
package registry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
)

// Login is what a registry asks for.
type Login struct{ User, Password string }

const (
	wait  = 20 * time.Second // the longest that a cloud may take to answer
	spare = 15 * time.Minute // a login that ends sooner than this is replaced, as an image takes a while to read
)

// The addresses that each cloud runs itself. Nobody else can have one, so a login can't end up with
// somebody who has only named an image cleverly.
var (
	amazon = regexp.MustCompile(`^[0-9]{12}\.dkr[.-]ecr(?:-fips)?\.([a-z0-9-]+)\.(?:amazonaws\.(?:com|com\.cn|eu)|on\.aws|on\.amazonwebservices\.com\.cn)$`)
	google = regexp.MustCompile(`^(?:(?:[a-z0-9-]+\.)?gcr\.io|[a-z0-9-]+\.pkg\.dev)$`)
	azure  = regexp.MustCompile(`^[a-z0-9-]+\.azurecr\.(?:io|cn|us)$`)
)

// Logins finds logins and keeps each one until shortly before it ends.
type Logins struct {
	mu   sync.Mutex
	kept map[string]kept

	// tests replace these
	metadata string       // Google's metadata server, which every pod there can ask
	client   *http.Client // for Azure
	scheme   string
}

type kept struct {
	login Login
	until time.Time
}

// For gives the login for a registry. There's none if it isn't one of these clouds', if there's a
// login for it in Docker's config file or if the pod has no identity.
func (l *Logins) For(ctx context.Context, host string) (*Login, error) {
	var name string
	var ask func(context.Context, string) (Login, time.Time, error)
	switch {
	case amazon.MatchString(host):
		name, ask = "AWS", l.fromAmazon
	case google.MatchString(host):
		name, ask = "Google Cloud", l.fromGoogle
	case azure.MatchString(host):
		name, ask = "Azure", l.fromAzure
	default:
		return nil, nil
	}
	if inFile(host) {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, ok := l.kept[host]; ok && time.Until(k.until) > spare {
		return &k.login, nil
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	login, until, err := ask(ctx, host)
	if errors.Is(err, errNoIdentity) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("%s gave no login: %w", name, err)
	}
	if l.kept == nil {
		l.kept = map[string]kept{}
	}
	l.kept[host] = kept{login, until}
	return &login, nil
}

var errNoIdentity = errors.New("this pod has no identity there")

// fromAmazon uses Amazon's own library, which knows every way that a pod can get an identity: EKS Pod
// Identity, a role for its service account or the node's role.
func (l *Logins) fromAmazon(ctx context.Context, host string) (Login, time.Time, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(amazon.FindStringSubmatch(host)[1]))
	if err != nil {
		return Login{}, time.Time{}, err
	}
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		// a pod that was given an identity should hear why it doesn't work
		for _, v := range []string{"AWS_ROLE_ARN", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_ACCESS_KEY_ID"} {
			if os.Getenv(v) != "" {
				return Login{}, time.Time{}, err
			}
		}
		return Login{}, time.Time{}, errNoIdentity
	}
	out, err := ecr.NewFromConfig(cfg).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return Login{}, time.Time{}, err
	}
	for _, d := range out.AuthorizationData {
		if d.AuthorizationToken == nil || d.ExpiresAt == nil {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(*d.AuthorizationToken)
		if user, password, ok := strings.Cut(string(raw), ":"); err == nil && ok {
			return Login{user, password}, *d.ExpiresAt, nil
		}
	}
	return Login{}, time.Time{}, errors.New("its answer had no login in it")
}

// fromGoogle asks the metadata server, which answers for the pod's Workload Identity or the node.
func (l *Logins) fromGoogle(ctx context.Context, _ string) (Login, time.Time, error) {
	base := l.metadata
	if base == "" {
		base = "http://metadata.google.internal"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return Login{}, time.Time{}, err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	// never through a proxy, as it's this machine's own address
	direct := &http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, DisableKeepAlives: true}}
	resp, err := direct.Do(req)
	if err != nil {
		return Login{}, time.Time{}, errNoIdentity
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Metadata-Flavor") != "Google" || resp.StatusCode == http.StatusNotFound {
		return Login{}, time.Time{}, errNoIdentity
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := read(resp, &t); err != nil {
		return Login{}, time.Time{}, err
	}
	if t.AccessToken == "" {
		return Login{}, time.Time{}, errors.New("its answer had no login in it")
	}
	return Login{"oauth2accesstoken", t.AccessToken}, time.Now().Add(time.Duration(t.ExpiresIn) * time.Second), nil
}

// fromAzure swaps the pod's Workload Identity for a token, then that token for the registry's login.
func (l *Logins) fromAzure(ctx context.Context, host string) (Login, time.Time, error) {
	id, tenant, file := os.Getenv("AZURE_CLIENT_ID"), os.Getenv("AZURE_TENANT_ID"), os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
	if id == "" || tenant == "" || file == "" {
		return Login{}, time.Time{}, errNoIdentity
	}
	proof, err := os.ReadFile(file)
	if err != nil {
		return Login{}, time.Time{}, err
	}
	authority := os.Getenv("AZURE_AUTHORITY_HOST")
	if authority == "" {
		authority = "https://login.microsoftonline.com/"
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := l.post(ctx, strings.TrimSuffix(authority, "/")+"/"+url.PathEscape(tenant)+"/oauth2/v2.0/token", url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {id},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {strings.TrimSpace(string(proof))},
		"scope":                 {"https://containerregistry.azure.net/.default"},
	}, &token); err != nil {
		return Login{}, time.Time{}, err
	}
	scheme := l.scheme
	if scheme == "" {
		scheme = "https"
	}
	var refresh struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := l.post(ctx, scheme+"://"+host+"/oauth2/exchange", url.Values{
		"grant_type": {"access_token"}, "service": {host}, "tenant": {tenant}, "access_token": {token.AccessToken},
	}, &refresh); err != nil {
		return Login{}, time.Time{}, err
	}
	if refresh.RefreshToken == "" {
		return Login{}, time.Time{}, errors.New("its answer had no login in it")
	}
	// Azure's last three hours. An hour is plenty and doesn't rely on that
	return Login{"00000000-0000-0000-0000-000000000000", refresh.RefreshToken}, time.Now().Add(time.Hour), nil
}

func (l *Logins) post(ctx context.Context, to string, form url.Values, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := http.Client{}
	if l.client != nil {
		c = *l.client
	}
	// what's sent is as good as a password, so it goes to this address and nowhere else
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return read(resp, into)
}

// read takes an answer apart. What a cloud says went wrong is only given by its code, so that no part
// of a token can end up in a message.
func read(resp *http.Response, into any) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if _ = json.Unmarshal(body, &e); errorCode.MatchString(e.Error) {
			return fmt.Errorf("%s answered %s (%s)", resp.Request.URL.Host, resp.Status, e.Error)
		}
		return fmt.Errorf("%s answered %s", resp.Request.URL.Host, resp.Status)
	}
	if json.Unmarshal(body, into) != nil {
		return fmt.Errorf("%s gave an answer that isn't JSON", resp.Request.URL.Host)
	}
	return nil
}

var errorCode = regexp.MustCompile(`^[a-z_]{1,40}$`)

// inFile says whether Docker's config file covers a registry. That login was given on purpose, so it
// comes first.
func inFile(host string) bool {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return false
		}
		dir = filepath.Join(home, ".docker")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return false
	}
	var c struct {
		Auths       map[string]json.RawMessage `json:"auths"`
		CredHelpers map[string]string          `json:"credHelpers"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return false
	}
	for name := range c.Auths {
		name = strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://")
		if name, _, _ = strings.Cut(name, "/"); strings.EqualFold(name, host) {
			return true
		}
	}
	_, ok := c.CredHelpers[host]
	return ok
}

// Host is the registry in an image's name, without which it's Docker Hub's.
func Host(image string) string {
	first, _, more := strings.Cut(image, "/")
	if more && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return strings.ToLower(first)
	}
	return "docker.io"
}
