package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

func TestFamily(t *testing.T) {
	for name, want := range map[string]string{
		"krb5-libs": "krb5", "krb5": "krb", "libgstreamer1.0-0": "gstreamer", "gstreamer1.0": "gstreamer", "qemu": "qemu", "lxd-agent-loader": "lxd",
		"postgresql-16": "postgresql", "php7.3": "php", "openssl": "openssl", "cups": "cups",
		"bc": "bc", "libx11": "libx11", "m4": "m4", // too short to look for in other names
	} {
		if got := family(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func related(i Inventory, names ...string) string {
	var out []string
	for _, f := range i.Facts(func(p Package) bool { return p.Named(names...) }) {
		if f.Kind == assess.RelatedPackages {
			out = append(out, f.Text)
		}
	}
	return strings.Join(out, "\n")
}

func TestRelatedPackages(t *testing.T) {
	i := Inventory{OS: "alpine 3.24.3", Packages: []Package{
		{Name: "krb5-libs", Source: "krb5", Version: "1.22.3-r0", Type: "apk"},
		{Name: "krb5-conf", Version: "1.0-r2", Type: "apk"},
		{Name: "curl", Version: "8.23.0-r0", Type: "apk"},
		{Name: "github.com/jcmturner/gokrb5", Version: "v8.4.4", Type: "golang"},
		{Name: "lxd", Version: "5.21", Type: "snap"},
		{Name: "acme/krb5-proxy", Version: "3", Type: "container image"},
	}}
	want := `Of the 5 packages on this system, only these come from the source package krb5 or have "krb" in their name: ` +
		"github.com/jcmturner/gokrb5 v8.4.4 (golang), krb5-conf 1.0-r2, krb5-libs 1.22.3-r0. " +
		"Snaps are included. Programs installed without a package manager may be missing from the list"
	if got := related(i, "krb5"); got != want {
		t.Errorf("got\n%s", got)
	}
	// having no snaps isn't the same as nobody having looked
	none := Inventory{OS: "ubuntu 24.04", Packages: i.Packages[:2]}
	if got := related(none, "krb5"); strings.Contains(got, "naps") {
		t.Errorf("nobody looked: %s", got)
	}
	none.SawSnaps = true
	if got := related(none, "krb5"); !strings.Contains(got, ". There are no snaps. Programs installed") {
		t.Errorf("there are none: %s", got)
	}
	// a library in a program isn't split into packages
	if got := related(i, "github.com/jcmturner/gokrb5"); got != "" {
		t.Errorf("for a Go module: %s", got)
	}
	// a Dockerfile names what it installs, not what comes with it
	i.OS = ""
	if got := related(i, "krb5"); got != "" {
		t.Errorf("for a repo: %s", got)
	}
}

// Half of a system can have "perl" in its name. Then only those from the same source are
// listed and it says so, as leaving some out quietly would make them look missing.
func TestRelatedPackagesAreNeverCutShort(t *testing.T) {
	i := Inventory{OS: "debian 13", Packages: []Package{{Name: "perl", Version: "5.40", Type: "deb"}, {Name: "perl-base", Source: "perl", Version: "5.40", Type: "deb"}}}
	for n := range maxRelated {
		i.Packages = append(i.Packages, Package{Name: fmt.Sprintf("libthing%d-perl", n), Version: "1", Type: "deb"})
	}
	got := related(i, "perl")
	if strings.Contains(got, "in their name") || strings.Contains(got, "libthing") || !strings.Contains(got, "source package perl: perl 5.40, perl-base 5.40.") {
		t.Errorf("got %s", got)
	}
}
