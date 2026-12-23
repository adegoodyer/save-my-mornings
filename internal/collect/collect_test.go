package collect

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// prints is a syft that answers with a file's contents.
func prints(t *testing.T, file string) Syft {
	t.Helper()
	abs, err := filepath.Abs(file)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "syft")
	if err := os.WriteFile(path, []byte("#!/bin/sh\ncat '"+abs+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return Syft{Command: path}
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func facts(i Inventory, names ...string) string {
	var lines []string
	for _, f := range i.Facts(func(p Package) bool { return p.Named(names...) }) {
		lines = append(lines, f.Kind+": "+f.Text)
	}
	return strings.Join(lines, "\n")
}

func TestImageFacts(t *testing.T) {
	for _, tt := range []struct {
		file, name string
		want       []string
	}{
		{"php-fpm-alpine.json", "php-fpm", []string{
			"package: php-fpm 8.2.30 (a program in the image that no package manager installed, in usr/local/sbin/php-fpm)",
			"os: Alpine Linux v3.23, amd64, C library musl 1.2.5-r23",
			"the image starts: docker-php-entrypoint php-fpm",
			"listens on 9000/tcp",
		}},
		// found by its source package
		{"php-fpm-alpine.json", "openssl", []string{"package: libssl3 3.5.6-r0 (apk package, on Alpine Linux v3.23, from source package openssl, packaged by Natanael Copa)"}},
		// looks like Debian's, but comes from nginx.org
		{"nginx.json", "nginx", []string{"nginx 1.29.3-1~trixie (deb package, on Debian GNU/Linux 13 (trixie), packaged by NGINX Packaging)", "C library libc6"}},
		{"nginx.json", "openssl", []string{"libssl3t64 3.5.4-1~deb13u1", "packaged by Debian OpenSSL Team"}},
		// "release" is a word for an rpm and an object for Java
		{"rocky.json", "vim", []string{"vim-minimal 2:8.2.2637-20.el9_1 (rpm package, on Rocky Linux 9.3 (Blue Onyx), from source package vim, packaged by Rocky Enterprise Software Foundation)"}},
		{"temurin.json", "openjdk", []string{"openjdk 17.0.15+6", "packaged by Eclipse Adoptium"}},
	} {
		inv, err := prints(t, "testdata/"+tt.file).Image(t.Context(), "example/image:1")
		if err != nil {
			t.Fatal(err)
		}
		got := facts(inv, tt.name)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s in %s: no %q in:\n%s", tt.name, tt.file, w, got)
			}
		}
	}
}

func TestNothingMatchesNoFacts(t *testing.T) {
	inv, err := prints(t, "testdata/nginx.json").Image(t.Context(), "example/image:1")
	if err != nil {
		t.Fatal(err)
	}
	if got := facts(inv, "django"); got != "" {
		t.Errorf("got %s", got)
	}
}

func TestImageKeepsSecretsOut(t *testing.T) {
	config, err := json.Marshal(map[string]any{"config": map[string]any{
		"Entrypoint": []string{"app", "--db-password", "hunter2", "--api-key=hunter2"},
		"Cmd":        []string{"postgres://app:hunter2@db/shop", "PGPASSWORD=hunter2"},
		"Env":        []string{"DB_PASSWORD=hunter2", "STRIPE=hunter2", "JAVA_TOOL_OPTIONS=-XX:UseAVX=2 -Djavax.net.ssl.keyStorePassword=hunter2"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.json")
	body := `{"artifacts":[{"name":"app","version":"1","type":"binary"}],"source":{"metadata":{"config":"` + base64.StdEncoding.EncodeToString(config) + `"}}}`
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := prints(t, file).Image(t.Context(), "example/image:1")
	if err != nil {
		t.Fatal(err)
	}
	got := facts(inv, "app")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "STRIPE") {
		t.Errorf("a secret got through:\n%s", got)
	}
	if !strings.Contains(got, "-XX:UseAVX=2") {
		t.Errorf("a setting that matters was lost:\n%s", got)
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		`password: "a b"`:                 `password: [removed]`,
		`{"token": "abc", "port": 1}`:     `{"token": [removed], "port": 1}`,
		`--secret abc --port 1`:           `--secret [removed] --port 1`,
		`redis://:abc@cache:6379`:         `redis://:[removed]@cache:6379`,
		`PasswordAuthentication yes`:      `PasswordAuthentication yes`,
		`listen 443 quic reuseport;`:      `listen 443 quic reuseport;`,
		`php-fpm --nodaemonize`:           `php-fpm --nodaemonize`,
		`nginx -g daemon off;`:            `nginx -g daemon off;`,
		`AWS_SECRET_ACCESS_KEY=abc/d+e==`: `AWS_SECRET_ACCESS_KEY=[removed]`,
	} {
		if got := redact(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

const repoReport = `{"artifacts":[
	{"name":"vite","version":"8.2.3","type":"npm","locations":[{"path":"/web/package-lock.json"}]},
	{"name":"axios","version":"1.18.0","type":"npm","locations":[{"path":"/web/package-lock.json"}]},
	{"name":"follow-redirects","version":"1.15.9","type":"npm","locations":[{"path":"/web/package-lock.json"}]},
	{"name":"stdlib","version":"go1.20","type":"go-module","locations":[{"path":"/bin/app"}]}]}`

func repo(t *testing.T) (Syft, string) {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, map[string]string{
		".gitignore":            "/bin/\n",
		"bin/app":               "an old build",
		"web/package-lock.json": "{}",
		"web/package.json":      `{"dependencies":{"axios":"^1"},"devDependencies":{"vite":"^8"}}`,
		"Dockerfile": `FROM debian:bookworm-slim AS base
# RUN apt-get install -y telnetd
RUN apt-get update && \
  apt-get install -y --no-install-recommends php7.3 \
    php7.3-fpm=7.3.33-34 "$EXTRA" && rm -rf /var/lib/apt
CMD ["php-fpm7.3", "--token=hunter2"]
`,
		"tools/api.Dockerfile": "FROM alpine:3.22\nRUN apk add --no-cache --virtual .deps gcc openssh-server\n",
	})
	report := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(report, []byte(repoReport), 0o600); err != nil {
		t.Fatal(err)
	}
	return prints(t, report), dir
}

func TestRepoFacts(t *testing.T) {
	syft, dir := repo(t)
	if err := exec.Command("git", "init", "-q", dir).Run(); err != nil {
		t.Skip("needs git")
	}
	inv, err := syft.Repo(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"vite":             "vite 8.2.3 (npm, a development dependency only, in web/package-lock.json)",
		"axios":            "axios 1.18.0 (npm, in web/package-lock.json)",
		"follow-redirects": "follow-redirects 1.15.9 (npm, in web/package-lock.json)",
		"php7.3":           "php7.3 (version not known) (deb package, installed by Dockerfile, which doesn't say which version)",
		"php7.3-fpm":       "php7.3-fpm 7.3.33-34 (deb package, installed by Dockerfile)",
		"openssh-server":   "openssh-server (version not known) (apk package, installed by tools/api.Dockerfile, which doesn't say which version)",
	} {
		got := facts(inv, name)
		if !strings.Contains(got, "package: "+want+"\n") {
			t.Errorf("%s: no %q in:\n%s", name, want, got)
		}
		if !strings.Contains(got, "repo: these are the repository's files") || !strings.Contains(got, "dockerfile: Dockerfile: FROM debian:bookworm-slim AS base") {
			t.Errorf("%s: the context is missing:\n%s", name, got)
		}
		if strings.Contains(got, "hunter2") {
			t.Errorf("a secret got through:\n%s", got)
		}
	}
	for _, name := range []string{"stdlib", "telnetd", ".deps", "$EXTRA", "rm"} {
		if got := facts(inv, name); got != "" {
			t.Errorf("%s isn't part of the repo:\n%s", name, got)
		}
	}
}

// Nothing is installed from a Dockerfile alone, but what it builds on can still be affected.
func TestWhatADockerfileBuildsOn(t *testing.T) {
	syft, _ := repo(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"Dockerfile": `ARG V=8.2
FROM --platform=linux/amd64 node:24.1 AS assets
FROM php:${V}-fpm AS base
FROM base
FROM registry.example.com/team/$NAME:1
FROM scratch
`})
	inv, err := syft.Repo(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range inv.Packages {
		if p.Type == "container image" {
			got = append(got, strings.TrimSpace(p.Name+" "+p.Version))
		}
	}
	if !slices.Equal(got, []string{"node 24.1", "php"}) {
		t.Errorf("got %q", got)
	}
	if len(inv.Gaps) != 1 || !strings.HasPrefix(inv.Gaps[0], "Dockerfile builds on node:24.1 and php:${V}-fpm and registry.example.com/team/$NAME:1 and") {
		t.Errorf("gaps: %q", inv.Gaps)
	}
}

// Whose a jar is comes from the jar. Syft fills in a guess when it doesn't say.
func TestJars(t *testing.T) {
	report := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(report, []byte(`{"artifacts":[
		{"name":"log4j-core","version":"2.11.1","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.11.1","metadata":{"pomProperties":{"groupId":"org.apache.logging.log4j"}}},
		{"name":"core","version":"7","type":"java-archive","purl":"pkg:maven/org.apache.logging.log4j/core@7","metadata":{"manifest":{}}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := prints(t, report).Image(t.Context(), "example/image:1")
	if err != nil || inv.Packages[0].Name != "org.apache.logging.log4j:log4j-core" || inv.Packages[1].Name != "core" {
		t.Errorf("got %+v, %v", inv.Packages, err)
	}
}

func TestRepoWithoutGit(t *testing.T) {
	syft, dir := repo(t)
	inv, err := syft.Repo(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(inv.Packages, func(p Package) bool { return p.Name == "vite" && p.Dev }) {
		t.Errorf("no vite in %+v", inv.Packages)
	}
}

func TestErrors(t *testing.T) {
	if _, err := (Syft{Command: "no-such-syft"}).Image(t.Context(), "x"); err == nil || !strings.Contains(err.Error(), "isn't installed") {
		t.Errorf("got %v", err)
	}
	if _, err := (Syft{Command: "false"}).Image(t.Context(), "--config=x"); err == nil || !strings.Contains(err.Error(), "isn't an image") {
		t.Errorf("got %v", err)
	}
	if _, err := (Syft{Command: "false"}).Image(t.Context(), "x"); err == nil {
		t.Error("a failed scan gave no error: it would look like an empty image")
	}
	if _, err := (Syft{}).Repo(t.Context(), "collect.go"); err == nil || !strings.Contains(err.Error(), "isn't a folder") {
		t.Errorf("got %v", err)
	}
}

// A stand-in can't show what the real Syft leaves out.
func TestRealSyft(t *testing.T) {
	if _, err := exec.LookPath("syft"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs syft: see mise.toml")
		}
		t.Skip("needs syft")
	}
	dir := t.TempDir()
	write(t, dir, map[string]string{
		".syft.yaml":   "exclude: ['./**/package-lock.json']\n",
		"package.json": `{"devDependencies":{"vite":"8.2.3"},"dependencies":{"axios":"1.18.0"}}`,
		"package-lock.json": `{"name":"site","lockfileVersion":3,"packages":{
			"":{"devDependencies":{"vite":"8.2.3"},"dependencies":{"axios":"1.18.0"}},
			"node_modules/axios":{"version":"1.18.0"},
			"node_modules/vite":{"version":"8.2.3","dev":true}}}`,
		"composer.lock":    `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.9.2"}],"packages-dev":[{"name":"phpunit/phpunit","version":"11.5.0"}]}`,
		"requirements.txt": "Django==5.2.18\n",
		"go.mod":           "module example.com/x\n\ngo 1.27\n\nrequire golang.org/x/net v0.40.0\n",
	})
	t.Chdir(dir) // as if run from inside the repo
	inv, err := Syft{}.Repo(t.Context(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"vite":              "vite 8.2.3 (npm, a development dependency only, in package-lock.json)",
		"axios":             "axios 1.18.0 (npm, in package-lock.json)",
		"guzzlehttp/guzzle": "guzzlehttp/guzzle 7.9.2",
		"phpunit/phpunit":   "phpunit/phpunit 11.5.0 (php-composer, a development dependency only, in composer.lock)",
		"Django":            "django 5.2.18 (python, in requirements.txt)",
		"golang.org/x/net":  "golang.org/x/net v0.40.0",
	} {
		if got := facts(inv, name); !strings.Contains(got, want) {
			t.Errorf("%s: no %q in:\n%s", name, want, got)
		}
	}
}

func TestGapsAreNamed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"package-lock.json":       "{}",
		"packages/a/package.json": "{}", // a workspace, locked at the top
		"api/composer.json":       "{}",
	})
	report := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(report, []byte(`{"artifacts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := prints(t, report).Repo(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"api/composer.json has no lockfile, so the versions it installs aren't known"}; !slices.Equal(inv.Gaps, want) {
		t.Errorf("repo: got %q", inv.Gaps)
	}
	if inv, err = prints(t, report).Image(t.Context(), "example/image:1"); err != nil || len(inv.Gaps) != 1 {
		t.Errorf("image: got %q, %v", inv.Gaps, err)
	}
}

// N.5: a settings line with a password in it leaves the machine without the password.
func TestASettingNeverHoldsItsSecret(t *testing.T) {
	for name, line := range map[string]string{
		"nginx proxy_set_header":      `proxy_set_header Authorization "Basic hunter2";`,
		"nginx fastcgi_param":         `fastcgi_param DB_PASSWORD hunter2;`,
		"nginx set":                   `set $api_token "a hunter2";`,
		"nginx add_header":            `add_header X-Api-Key "hunter2";`,
		"apache SetEnv":               `SetEnv DB_PASSWORD hunter2`,
		"apache RequestHeader":        `RequestHeader set Cookie "session hunter2"`,
		"haproxy server":              `server a 10.0.0.1:80 password hunter2`,
		"postgresql primary_conninfo": `primary_conninfo = 'host=10.0.0.1 password=hunter2'`,
	} {
		s, err := ParseSetting(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := s.fact("@read /etc/x\n" + line + "\n@end")
		if err != nil || strings.Contains(f.Text, "hunter2") || !strings.Contains(f.Text, removed) {
			t.Errorf("%s: %q, %v", name, f.Text, err)
		}
	}
	for _, line := range []string{"listen 443 ssl;", "proxy_set_header Authorization $http_authorization;", "PasswordAuthentication", "server_tokens;"} {
		if got := redactSetting(line); got != line {
			t.Errorf("%s became %s", line, got)
		}
	}
}
