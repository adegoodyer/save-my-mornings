package collect

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDocker answers Docker's list of containers on a unix socket.
func fakeDocker(t *testing.T, body string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestDockerContainers(t *testing.T) {
	sock := fakeDocker(t, `[
	  {"Id":"aaa111","Names":["/kuma"],"Image":"louislam/uptime-kuma:2.0.2","ImageID":"sha256:img1","Ports":[{"IP":"0.0.0.0","PrivatePort":3001,"PublicPort":3001,"Type":"tcp"},{"IP":"::","PrivatePort":3001,"PublicPort":3001,"Type":"tcp"}]},
	  {"Id":"bbb222","Names":["/kuma-backup"],"Image":"louislam/uptime-kuma:2.0.2","ImageID":"sha256:img1","Ports":[]},
	  {"Id":"ccc333","Names":["/broken"],"Image":"private.example.com/x:1","ImageID":"sha256:img2","Ports":[]}
	]`)
	// Syft answers with the nginx image's list for img1 and fails for img2. It's counted, as each
	// image should be scanned once
	abs, _ := filepath.Abs("testdata/nginx.json")
	script := filepath.Join(t.TempDir(), "syft")
	count := filepath.Join(t.TempDir(), "count")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho x >> '"+count+"'\ncase \"$*\" in *img2*) echo 'no such image' >&2; exit 1;; esac\ncat '"+abs+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := Docker{Socket: sock, Syft: Syft{Command: script}}
	invs, gaps, err := d.Containers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(count); strings.Count(string(b), "x") != 2 {
		t.Errorf("each image should be scanned once: %q", b)
	}
	if len(invs) != 2 || invs[0].Name != "kuma" || invs[1].Name != "kuma-backup" || len(invs[0].Packages) == 0 {
		t.Fatalf("containers: %d %+v", len(invs), invs)
	}
	exposure := func(i Inventory) string {
		for _, f := range i.Context {
			if f.Kind == "exposure" {
				return f.Text
			}
		}
		return ""
	}
	if e := exposure(invs[0]); !strings.Contains(e, "0.0.0.0:3001->3001/tcp") || strings.Count(e, "3001->3001") != 2 {
		t.Errorf("kuma's exposure: %q", e)
	}
	if e := exposure(invs[1]); !strings.Contains(e, "publishes no ports") {
		t.Errorf("kuma-backup's exposure: %q", e)
	}
	var image Package
	for _, p := range invs[0].Packages {
		if p.Type == "container image" {
			image = p
		}
	}
	if image.Name != "uptime-kuma" || image.Version != "2.0.2" {
		t.Errorf("the container's own image: %+v", image)
	}
	if len(gaps) != 1 || !strings.Contains(gaps[0], "broken couldn't be read") {
		t.Errorf("gaps: %q", gaps)
	}
	if fp := d.Fingerprint(t.Context()); !strings.Contains(fp, "aaa111 sha256:img1 kuma") {
		t.Errorf("fingerprint: %q", fp)
	}
	if _, _, err := (Docker{Socket: filepath.Join(t.TempDir(), "none.sock")}).Containers(t.Context()); err == nil || !strings.Contains(err.Error(), "docker group") {
		t.Errorf("no socket: %v", err)
	}
}
