package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/registry"
)

// unpacked is what the server ends up with: each system with the packages of its image.
func unpacked(t *testing.T, a API, c Cluster) Cluster {
	t.Helper()
	out := c
	out.Systems = slices.Clone(c.Systems)
	for i, s := range out.Systems {
		if s.Image == "" {
			continue
		}
		b, err := a.Images.Raw(s.Image)
		if err != nil {
			t.Fatal(err)
		}
		var img Image
		if err := json.Unmarshal(b, &img); err != nil {
			t.Fatal(err)
		}
		out.Systems[i].Packages, out.Systems[i].Image = append(img.Packages, s.Packages...), ""
	}
	return out
}

// With Trivy Operator, a collector finds the same packages and facts as kubectl does, though it only
// reads the lists it needs and each of them once.
func TestTheAPIReadsTrivysLists(t *testing.T) {
	c, _ := cluster(t, "")
	want, err := c.Read(t.Context(), "example")
	if err != nil {
		t.Fatal(err)
	}
	k, a := newKubeAPI(t, "core.json", "routes.json", "reports.json")
	got, err := a.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Images()) == 0 {
		t.Fatal("no image has packages")
	}
	for _, w := range want.Systems {
		g := system(t, unpacked(t, a, got), nodeName(w.Name))
		w.Name = g.Name
		g.Collected = w.Collected
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s:\n got %+v\nwant %+v", w.Name, g, w)
		}
	}
	lists := func() (n int) {
		k.mu.Lock()
		defer k.mu.Unlock()
		for _, p := range k.asked {
			if strings.Contains(p, "/sbomreports/") {
				n++
			}
		}
		return n
	}
	before := lists()
	again, err := a.Read(t.Context())
	if err != nil || again.Digest() != got.Digest() || lists() != before {
		t.Errorf("%v: reading it again asked for %d more lists and changed: %t", err, lists()-before, again.Digest() != got.Digest())
	}
	// after a restart they come from the files
	a.Images = &Images{Dir: a.Images.Dir}
	if again, err = a.Read(t.Context()); err != nil || again.Digest() != got.Digest() || lists() != before {
		t.Errorf("%v: a restart asked for %d more lists", err, lists()-before)
	}
}

func onePod(k *kubeAPI, image, id string) {
	k.lists["Node"] = []map[string]any{{"metadata": map[string]any{"name": "n1"}, "status": map[string]any{"nodeInfo": map[string]any{"architecture": "arm64"}}}}
	k.lists["Pod"] = []map[string]any{{
		"metadata": map[string]any{"namespace": "shop", "name": "db-0", "ownerReferences": []any{map[string]any{"kind": "StatefulSet", "name": "db"}}},
		"spec":     map[string]any{"nodeName": "n1", "containers": []any{map[string]any{"name": "db", "image": image}}},
		"status":   map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "db", "imageID": id}}},
	}}
}

func trivyList(name, tag string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": name, "namespace": "shop", "resourceVersion": "1", "labels": map[string]any{"trivy-operator.resource.namespace": "shop",
			"trivy-operator.resource.kind": "StatefulSet", "trivy-operator.resource.name": "db", "trivy-operator.container.name": "db"}},
		"report": map[string]any{"registry": map[string]any{"server": "quay.io"}, "artifact": map[string]any{"repository": "acme/db", "tag": tag},
			"components": map[string]any{"components": []any{map[string]any{"type": "library", "name": "zlib", "version": "1.3", "purl": "pkg:apk/alpine/zlib@1.3"}}}},
	}
}

const pulled = "quay.io/acme/db@sha256:aaaa"

// A StatefulSet keeps its name when its image changes, so Trivy Operator's list may be about the old one.
func TestAnotherImagesListIsntUsed(t *testing.T) {
	k, a := newKubeAPI(t)
	onePod(k, "quay.io/acme/db:2", pulled)
	k.lists["SbomReport"] = []map[string]any{trivyList("old", "1")}
	for range 2 {
		c, err := a.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if s := system(t, c, "shop/db, container db"); s.Image != "" || len(s.Gaps) != 1 || s.Gaps[0] != "there's no package list for image quay.io/acme/db:2" {
			t.Errorf("image %q, gaps %q", s.Image, s.Gaps)
		}
	}
	if n := strings.Count(strings.Join(k.asked, "\n"), "/sbomreports/old"); n != 1 {
		t.Errorf("the list about another image was read %d times", n)
	}
	k.lists["SbomReport"] = append(k.lists["SbomReport"], trivyList("new", "2"))
	c, err := a.Read(t.Context())
	if err != nil || system(t, c, "shop/db, container db").Image == "" {
		t.Errorf("%v: the right list isn't used", err)
	}

	// one that's pinned has no tag, so the digest has to match
	pinned := trivyList("pinned", "")
	pinned["report"].(map[string]any)["artifact"].(map[string]any)["digest"] = "sha256:cccc"
	k.lists["SbomReport"] = append(k.lists["SbomReport"], pinned)
	onePod(k, "quay.io/acme/db@sha256:cccc", "quay.io/acme/db@sha256:cccc")
	if c, err = a.Read(t.Context()); err != nil || system(t, c, "shop/db, container db").Image == "" {
		t.Errorf("%v: the list of a pinned image isn't used", err)
	}

	k.refuse["/apis/aquasecurity.github.io/v1alpha1/sbomreports"] = http.StatusForbidden
	onePod(k, "quay.io/acme/db:3", "quay.io/acme/db@sha256:bbbb")
	if c, err = a.Read(t.Context()); err != nil || len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "Trivy Operator's package lists couldn't be read") {
		t.Errorf("%v: gaps %q", err, c.Gaps)
	}
}

func TestAnImageIsScannedOnce(t *testing.T) {
	k, a := newKubeAPI(t)
	onePod(k, "quay.io/acme/db:2", pulled)
	var asked []string
	fail := errors.New("the registry said no, password=hunter2")
	a.Images.Scan = func(_ context.Context, source, platform string) (Image, error) {
		asked = append(asked, source+" "+platform)
		return Image{OS: "Alpine", Packages: []Package{{Name: "musl", Version: "1.2.5", Type: "apk"}, {Name: "zlib", Version: "1.3", Type: "apk"}}}, fail
	}
	read := func() Inventory {
		t.Helper()
		c, err := a.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return system(t, c, "shop/db, container db")
	}
	if s := read(); len(s.Gaps) != 1 || !strings.Contains(s.Gaps[0], "no package list") || !strings.Contains(s.Gaps[0], "waiting to be scanned") {
		t.Errorf("before: %q", s.Gaps)
	}
	if n := a.Images.ScanWaiting(t.Context()); n != 1 || asked[0] != "quay.io/acme/db@sha256:aaaa linux/arm64" {
		t.Errorf("%d scanned: %q", n, asked)
	}
	if s := read(); len(s.Gaps) != 1 || !strings.Contains(s.Gaps[0], "no package list") || !strings.Contains(s.Gaps[0], "the registry said no") || strings.Contains(s.Gaps[0], "hunter2") {
		t.Errorf("failed: %q", s.Gaps)
	}
	if n := a.Images.ScanWaiting(t.Context()); n != 0 {
		t.Error("a failure is tried again straight away")
	}
	fail, a.Images.retry = nil, time.Nanosecond
	read()
	a.Images.ScanWaiting(t.Context())
	s := read()
	if s.Image == "" || len(s.Gaps) != 0 || s.OS != "Alpine" || !strings.Contains(s.Context[0].Text, "C library musl 1.2.5") || len(s.Packages) != 1 {
		t.Errorf("scanned: %+v", s)
	}
	read()
	if n := a.Images.ScanWaiting(t.Context()); n != 0 || len(asked) != 2 {
		t.Errorf("scanned again: %q", asked)
	}
	// somebody empties the folder
	if err := os.Remove(filepath.Join(a.Images.Dir, s.Image+".json")); err != nil {
		t.Fatal(err)
	}
	if s := read(); s.Image != "" || len(s.Gaps) != 1 {
		t.Errorf("a list that's gone is still used: %+v", s)
	}
}

// A scanner that's still starting says nothing about the image, so it stays in line.
func TestTheScannerIsDown(t *testing.T) {
	tries := 0
	i := &Images{Dir: t.TempDir(), pause: time.Microsecond, Scan: func(context.Context, string, string) (Image, error) {
		tries++
		if tries <= 30 {
			return Image{}, fmt.Errorf("%w here", ErrScannerDown)
		}
		return Image{Packages: []Package{{Name: "zlib"}}}, nil
	}}
	db := RunningImage{Name: "db:2"}
	i.keep([]RunningImage{db})
	if n := i.ScanWaiting(t.Context()); n != 0 || !strings.Contains(i.listed(db).gap, "waiting") {
		t.Errorf("%d scanned, %q", n, i.listed(db).gap)
	}
	if n := i.ScanWaiting(t.Context()); n != 1 || i.listed(db).image == "" {
		t.Errorf("%d scanned once it was back, %q", n, i.listed(db).gap)
	}
}

func TestListsNobodyUsesAreDeleted(t *testing.T) {
	i := &Images{Dir: t.TempDir()}
	old, recent := RunningImage{Name: "old:1"}, RunningImage{Name: "recent:1"}
	for _, r := range []RunningImage{old, recent} {
		if err := i.save(r.Key(), Image{Packages: []Package{{Name: "zlib"}}}); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(i.Dir, "notes.json")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	month := time.Now().Add(-31 * 24 * time.Hour)
	for _, f := range []string{i.path(old.Key()), other} {
		if err := os.Chtimes(f, month, month); err != nil {
			t.Fatal(err)
		}
	}
	i.keep(nil)
	for f, stays := range map[string]bool{i.path(old.Key()): false, i.path(recent.Key()): true, other: true} {
		if _, err := os.Stat(f); (err == nil) != stays {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestWhatToAskARegistryFor(t *testing.T) {
	for _, c := range []struct{ image, id, want string }{
		{"nginx", "docker.io/library/nginx@sha256:aa", "nginx@sha256:aa"},
		{"nginx:1.29", "docker-pullable://nginx@sha256:aa", "nginx@sha256:aa"},
		{"registry.example.com:5000/shop:2", "registry.example.com:5000/shop@sha256:aa", "registry.example.com:5000/shop@sha256:aa"},
		{"registry.example.com:5000/shop", "registry.example.com:5000/shop@sha256:aa", "registry.example.com:5000/shop@sha256:aa"},
		{"nginx:1.29@sha256:aa", "docker.io/library/nginx@sha256:aa", "nginx@sha256:aa"},
		{"nginx:1.29", "sha256:bb", "nginx:1.29"}, // the engine's own number for it, which registries don't know
		{"nginx:1.29", "docker://sha256:bb", "nginx:1.29"},
		{"nginx:1.29", "", "nginx:1.29"},
	} {
		if got := (RunningImage{Name: c.image, Digest: digestOf(c.id)}).Source(); got != c.want {
			t.Errorf("%s, %s: %s, not %s", c.image, c.id, got, c.want)
		}
	}
	a, b := RunningImage{Name: "x:1", Digest: "sha256:aa", Arch: "amd64"}, RunningImage{Name: "x:1", Digest: "sha256:aa", Arch: "arm64"}
	if a.Key() == b.Key() {
		t.Error("two architectures count as one image")
	}
	for image, moving := range map[string]bool{"nginx": true, "nginx:latest": true, "host:5000/nginx": true, "nginx:1.29": false, "nginx@sha256:aa": false} {
		if movingTag(image) != moving {
			t.Errorf("%s: %t", image, !moving)
		}
	}
}

// smm check has the same choice to make as the collector.
func TestKubectlDoesntUseAnotherImagesListEither(t *testing.T) {
	lists := func(tag string) string {
		b, err := json.Marshal(map[string]any{"items": []any{trivyList("one", tag)}})
		if err != nil {
			t.Fatal(err)
		}
		return `*" get sbomreports."*) echo '` + string(b) + `' ;;`
	}
	db := running{pod: pod{meta: meta{Namespace: "shop", Name: "db-0"}}, container: container{Name: "db", Image: "quay.io/acme/db:2"}}
	db.OwnerReferences = append(db.OwnerReferences, struct{ Kind, Name string }{"StatefulSet", "db"})
	for tag, right := range map[string]bool{"2": true, "1": false} {
		c, _ := cluster(t, lists(tag))
		of, err := kubectl{c, "example"}.packages(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if l := of(db); (len(l.packages) == 1) != right || (l.gap == "") != right {
			t.Errorf("a list for tag %s: %+v", tag, l)
		}
	}
}

func TestTheSameImage(t *testing.T) {
	const hub = "index.docker.io/library/nginx"
	for _, c := range []struct {
		image string
		list  named
		same  bool
	}{
		{"nginx", named{hub, "latest", ""}, true},
		{"docker.io/library/nginx:1.29", named{hub, "1.29", ""}, true},
		{"nginx:1.29", named{hub, "1.28", ""}, false},
		{"nginx:1.29", named{"quay.io/library/nginx", "1.29", ""}, false},
		{"nginx:1.29@sha256:aa", named{hub, "", "sha256:aa"}, true}, // Trivy Operator may leave the tag out then
		{"nginx:1.29@sha256:aa", named{hub, "1.29", ""}, true},
		{"nginx:1.29@sha256:aa", named{hub, "1.29", "sha256:bb"}, false},
		{"nginx@sha256:aa", named{hub, "", "sha256:aa"}, true},
		{"nginx@sha256:aa", named{hub, "latest", ""}, false},
		{"localhost:5000/shop:2", named{"localhost:5000/shop", "2", ""}, true},
	} {
		if got := c.list.same(nameOf(c.image)); got != c.same {
			t.Errorf("%s and %+v: %t", c.image, c.list, got)
		}
	}
}

func TestWhyAnImageCouldntBeRead(t *testing.T) {
	for says, want := range map[string]string{
		"[0001]  WARN something\n[0002] ERROR \x1b[31mcould not determine source:\n  - oci-registry: GET https://x: MANIFEST_UNKNOWN: Requested entity was not found.\x1b[0m": "the registry doesn't have it",
		"[0002] ERROR could not determine source:\n  - oci-registry: GET https://x: DENIED: requested access to the resource is denied":                                       "needs a login",
		"[0002] ERROR could not determine source:\n  - oci-model: GET https://x: unexpected status code 401 Unauthorized: Not Authorized":                                     "needs a login",
		"[0002] ERROR could not determine source:\n  - oci-registry: dial tcp: lookup x: no such host":                                                                        "no such host",
	} {
		command := filepath.Join(t.TempDir(), "syft")
		if err := os.WriteFile(command, []byte("#!/bin/sh\ncat >&2 <<'E'\n"+says+"\nE\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := (Syft{Command: command}).FromRegistry(t.Context(), "x", ""); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%q, not %q", err, want)
		}
	}
}

func TestFromRegistryRefusesOptions(t *testing.T) {
	s := Syft{Command: "false"}
	for _, c := range [][2]string{{"--config=x", ""}, {"a b", ""}, {"", ""}, {"nginx", "--x"}, {"nginx", "linux"}} {
		if _, err := s.FromRegistry(t.Context(), c[0], c[1]); err == nil || !strings.Contains(err.Error(), "isn't a") {
			t.Errorf("%q: %v", c, err)
		}
	}
}

func TestFromRegistryUsesACloudsLogin(t *testing.T) {
	const denied = "[0002] ERROR could not determine source: GET https://x: DENIED: no"
	for _, c := range []struct {
		name, script string
		login        *registry.Login
		err          error
		want         string // in the error, none if it works
	}{
		{"works", `[ "$SYFT_REGISTRY_AUTH_AUTHORITY $SYFT_REGISTRY_AUTH_USERNAME $SYFT_REGISTRY_AUTH_PASSWORD" = "gcr.io u p" ] && echo '{}' && exit; echo '` + denied + `' >&2; exit 1`, &registry.Login{User: "u", Password: "p"}, nil, ""},
		{"public, but the identity may not pull there", `[ -z "$SYFT_REGISTRY_AUTH_PASSWORD" ] && echo '{}' && exit; echo '` + denied + `' >&2; exit 1`, &registry.Login{User: "u", Password: "p"}, nil, ""},
		{"refused", `echo '` + denied + `' >&2; exit 1`, &registry.Login{User: "u", Password: "secret"}, nil, "refused the login"},
		{"no login to be had", `echo '` + denied + `' >&2; exit 1`, nil, errors.New("AWS gave no login: no such role"), "needs a login, but AWS gave no login: no such role"},
		{"no login, but public", `echo '{}'`, nil, errors.New("AWS gave no login"), ""},
		{"gone", `echo '[0002] ERROR GET https://x: MANIFEST_UNKNOWN: x' >&2; exit 1`, &registry.Login{User: "u", Password: "p"}, nil, "doesn't have it"},
	} {
		command := filepath.Join(t.TempDir(), "syft")
		if err := os.WriteFile(command, []byte("#!/bin/sh\n"+c.script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		s := Syft{Command: command, Login: func(_ context.Context, host string) (*registry.Login, error) {
			if host != "gcr.io" {
				t.Errorf("%s: asked for %s", c.name, host)
			}
			return c.login, c.err
		}}
		_, err := s.FromRegistry(t.Context(), "gcr.io/a/b:1", "")
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "secret")) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
