package collect

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const sbom = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"component": {"type": "application", "name": "shop-api"}},
  "components": [
    {"type": "operating-system", "name": "debian", "version": "12"},
    {"type": "library", "name": "openssl", "version": "3.0.11-1~deb12u2", "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"},
    {"type": "library", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2"},
    {"type": "library", "name": "core", "purl": "pkg:npm/%40angular/core@17.0.1"},
    {"type": "library", "name": "log4j-core", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
    {"type": "library", "purl": "pkg:golang/golang.org/x/net@v0.17.0"},
    {"type": "library", "purl": "pkg:pypi/requests@2.31.0"},
    {"type": "library", "purl": "pkg:npm/express@4.18.2"},
    {"type": "file", "name": "/app/server.js"},
    {"type": "library", "name": "no purl here"},
    {"type": "application", "name": "nested", "components": [{"type": "library", "purl": "pkg:cargo/serde@1.0.193"}]}
  ]
}`

func TestCycloneDX(t *testing.T) {
	inv, err := ParseCycloneDX("shop-api", []byte(sbom))
	if err != nil {
		t.Fatal(err)
	}
	if inv.OS != "debian 12" {
		t.Errorf("OS: %q", inv.OS)
	}
	got := map[string]Package{}
	for _, p := range inv.Packages {
		got[p.Type+" "+p.Name] = p
	}
	want := map[string]string{
		"deb libssl3": "3.0.11-1~deb12u2", "npm express": "4.18.2", "npm @angular/core": "17.0.1",
		"java-archive org.apache.logging.log4j:log4j-core": "2.14.1", "go-module golang.org/x/net": "v0.17.0",
		"python requests": "2.31.0", "rust-crate serde": "1.0.193",
	}
	for k, v := range want {
		if got[k].Version != v {
			t.Errorf("%s: %+v", k, got[k])
		}
	}
	if len(inv.Packages) != len(want) {
		t.Errorf("packages: %d, want %d (the same one twice counts once): %+v", len(inv.Packages), len(want), inv.Packages)
	}
	if got["deb libssl3"].Source != "openssl" {
		t.Errorf("a deb's source package: %+v", got["deb libssl3"])
	}
	if len(inv.Gaps) != 1 || !strings.Contains(inv.Gaps[0], "1 entry in the uploaded list has no package URL") {
		t.Errorf("gaps: %q", inv.Gaps)
	}

	noOS := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","purl":"pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1"}]}`
	if inv, err := ParseCycloneDX("x", []byte(noOS)); err != nil || inv.OS != "alpine 3.19.1" {
		t.Errorf("the OS from a qualifier: %q, %v", inv.OS, err)
	}
	for doc, want := range map[string]string{
		`not json`:             "isn't JSON",
		`{"bomFormat":"SPDX"}`: "isn't a CycloneDX document",
		`{"bomFormat":"CycloneDX","specVersion":"1.2","components":[]}`:                              "smm reads 1.4 to 1.7",
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x"}]}`: "no packages",
	} {
		if _, err := ParseCycloneDX("x", []byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

// What Syft itself writes, for a folder with one npm package.
func TestCycloneDXFromSyft(t *testing.T) {
	raw, err := os.ReadFile("testdata/cyclonedx-syft.json")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := ParseCycloneDX("x", raw)
	if err != nil || !slices.ContainsFunc(inv.Packages, func(p Package) bool { return p.Type == "npm" && p.Name == "express" && p.Version == "4.18.2" }) {
		t.Errorf("got %+v, %v", inv.Packages, err)
	}
}
