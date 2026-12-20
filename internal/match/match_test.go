package match

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

func record(t *testing.T, file string) cve.Record {
	t.Helper()
	b, err := os.ReadFile("../../testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	r, err := cve.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func about(title string, affected ...cve.Affected) cve.Record {
	var r cve.Record
	r.Containers.CNA = cve.Container{Title: title, Affected: affected}
	return r
}

func matches(p collect.Package, b Book, r cve.Record) bool {
	return len(NewIndex([]collect.Inventory{{Packages: []collect.Package{p}}}, b).Match(r)) > 0
}

func TestMatch(t *testing.T) {
	book := Book{
		"package openjdk-17":        {Same: []string{"OpenJDK", "Java SE", "Oracle Java SE", "Oracle"}},
		"container image shop-java": {Same: []string{"GraalVM"}},
		"package php7.3":            {Same: []string{"PHP"}},
		"package nss":               {Same: []string{"NSS", "Network Security Services"}, PartOf: []string{"Firefox"}},
		"package krb5":              {Same: []string{"Kerberos 5", "MIT Kerberos", "krb5"}},
		"container image argocd":    {Same: []string{"Argo CD"}},
	}
	pkg := func(kind, name, source string) collect.Package {
		return collect.Package{Type: kind, Name: name, Source: source}
	}
	product := func(vendor, name string) cve.Record { return about("", cve.Affected{Vendor: vendor, Product: name}) }
	for _, tt := range []struct {
		name string
		p    collect.Package
		r    cve.Record
		want bool
	}{
		{"by its source package", pkg("deb", "libssl3", "openssl"), product("OpenSSL", "OpenSSL"), true},
		{"a learned name", pkg("deb", "openjdk-17-jre-headless", "openjdk-17"), record(t, "replay/java4shell/cve-1.json"), true},
		{"a learned name", pkg("deb", "php7.3-fpm", "php7.3"), record(t, "replay/php2shell/cve-1.json"), true},
		{"a name inside the product's", pkg("deb", "libkrb5-3", "krb5"), product("MIT", "Kerberos 5 (krb5)"), true},
		{"spelt another way", pkg("container image", "argocd", ""), product("argoproj", "Argo-CD"), true},
		{"a Go project", pkg("golang", "github.com/traefik/traefik/v3", ""), product("traefik", "traefik"), true},
		{"a Go package", pkg("golang", "golang.org/x/net", ""), product("golang.org/x/net", "golang.org/x/net/html"), true},
		{"another Go module", pkg("golang", "golang.org/x/net", ""), product("golang.org/x/crypto", "golang.org/x/crypto/ssh"), false},
		{"Go itself", pkg("golang", "stdlib", ""), product("Go standard library", "net/http"), true},
		{"Go's mime and npm's", pkg("npm", "mime", ""), product("Go standard library", "mime"), false},
		{"a Go package, by its path", pkg("golang", "golang.org/x/net", ""), about("", cve.Affected{Product: "net", PackageName: "golang.org/x/net"}), true},
		{"npm", pkg("npm", "vite", ""), record(t, "unseen/vite/cve-1.json"), true},
		{"PyPI", pkg("pypi", "Django", ""), record(t, "unseen/django/cve-1.json"), true},
		{"a distribution's own", pkg("apk", "openssh-server-pam", "openssh"), record(t, "unseen/openssh/cve-1.json"), true},
		{"the control plane", pkg("Kubernetes", "kube-apiserver", "kubernetes"), record(t, "unseen/kubernetes/cve-1.json"), true},
		{"no product, so by title", pkg("deb", "nginx", ""), about("Buffer overflow in nginx", cve.Affected{Product: "n/a", Vendor: "n/a"}), true},

		{"part of a larger product, which says so", pkg("deb", "libnss3", "nss"), about("Use-after-free in the Security: NSS component", cve.Affected{Vendor: "Mozilla", Product: "Firefox"}), true},
		{"part of a larger product, elsewhere in it", pkg("deb", "libnss3", "nss"), about("Use-after-free in the Graphics component", cve.Affected{Vendor: "Mozilla", Product: "Firefox"}), false},
		{"Red Hat's package", pkg("rpm", "openssl-libs", "openssl"), about("", cve.Affected{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 10", PackageName: "openssl"}), true},
		{"Red Hat's whole system", pkg("rpm", "redhat-release", ""), about("", cve.Affected{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 10", PackageName: "firefox"}), false},
		{"part of the vendor's name", pkg("deb", "openjdk-17-jre-headless", "openjdk-17"), product("Oracle Corporation", "Oracle Internet Directory"), false},
		{"an everyday word in a title", pkg("deb", "perl-base", "perl"), about("Foo::Bar versions before 1.2 for Perl", cve.Affected{}), false},
		{"a name in brackets", pkg("pypi", "grpcio", ""), product("Google", "gRPC Python (grpcio)"), true},
		{"a Go project by its vendor", pkg("golang", "github.com/hashicorp/consul", ""), product("HashiCorp", "Consul"), true},
		{"a Go project with the same last name", pkg("golang", "github.com/kvtools/consul", ""), product("HashiCorp", "Consul"), false},
		{"a Go project with a general name", pkg("golang", "github.com/urfave/cli/v2", ""), product("Devolutions", "CLI"), false},
		{"a WordPress plugin", pkg("deb", "python3-wheel", "wheel"), product("BdThemes", "Spin Wheel – Gamified Popups"), false},
		{"a Jenkins plugin", pkg("deb", "libpipeline1", "libpipeline"), product("Jenkins Project", "Jenkins libpipeline Groovy Plugin"), false},
		{"a general word as the whole name", pkg("container image", "hub", ""), product("JetBrains", "Hub"), false},
		{"a vendor alone", pkg("deb", "openjdk-17-jre-headless", "openjdk-17"), product("Oracle", "Oracle Database Server"), false},
		{"a library and a plugin named after it", pkg("npm", "axios", ""), product("someone", "Axios for WordPress"), false},
		{"a general word", pkg("deb", "server", ""), product("x", "Backup Server"), false},
		{"part of a word", pkg("deb", "git", ""), product("x", "GitLab"), false},
		{"a repo named after the library", pkg("npm", "tar", ""), product("isaacs", "node-tar"), true},
		{"and after its language", pkg("pypi", "msgpack", ""), product("msgpack", "msgpack-python"), true},
		{"in another language", pkg("npm", "msgpack", ""), product("msgpack", "msgpack-python"), false},
		{"a module in a repo", pkg("golang", "github.com/moby/sys/user", ""), product("moby", "sys"), true},
		{"another module in it, which the record names", pkg("golang", "github.com/moby/sys/user", ""), about("", cve.Affected{Vendor: "moby", Product: "sys", PackageName: "github.com/moby/sys/mountinfo"}), false},
		{"a part named after the whole", pkg("deb", "libsystemd0", "systemd"), product("systemd", "systemd-oomd"), true},
		{"Debian's number in a name", pkg("deb", "libglib2.0-0t64", "glib2.0"), about("", cve.Affected{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 10", PackageName: "glib2"}), true},
		{"Perl itself", pkg("deb", "perl-base", "perl"), product("", "perl"), true},
		{"a general word as the whole name, of no vendor", pkg("container image", "hub", ""), product("n/a", "Hub"), true},
		{"no product or title, so by the description", pkg("deb", "libsqlite3-0", "sqlite3"), described1("An issue in sqlite3 before 3.50 allows a local attacker to"), true},
		{"nor a name, so by its repo", pkg("golang", "github.com/coredns/coredns", ""), func() cve.Record {
			r := described1("An issue was discovered in the cache")
			r.Containers.CNA.References = []cve.Reference{{URL: "https://github.com/coredns/coredns/issues/1"}}
			return r
		}(), true},
		{"a Perl module", pkg("deb", "libhttp-message-perl", ""), described1("HTTP::Message versions before 6.46 for Perl"), true},
		{"a longer Perl module", pkg("deb", "libhttp-message-perl", ""), described1("HTTP::Message::Signature versions before 0.0.4 for Perl"), false},
		{"a word in a Perl module", pkg("apk", "libxcrypt", ""), described1("Crypt::JWT versions before 0.024 for Perl"), false},
		{"a repo in another registry", pkg("npm", "mime", ""), product("Symfony", "symfony/mime"), false},
		{"a repo as the product", pkg("rpm", "vim-minimal", "vim"), product("vim", "vim/vim"), true},
		{"Node, by a vendor named after it", pkg("binary", "node", ""), product("NodeJS", "Node"), true},
		{"PHP's official image, with nothing learned", pkg("binary", "php-fpm", ""), product("PHP Group", "PHP"), true},
		{"an everyday word in a description", pkg("container image", "server", ""), described1("Net::Server versions through 2.018 for Perl"), false},
		{"an edition", pkg("binary", "grafana", ""), product("Grafana", "Grafana OSS"), true},
		{"a jar by its Maven name", pkg("java-archive", "commons-compress", ""), about("", cve.Affected{Vendor: "Apache Software Foundation", Product: "Apache Commons Compress", PackageName: "org.apache.commons:commons-compress"}), true},
		{"a jar by its product", pkg("java-archive", "spring-security-web", ""), product("Spring", "Spring Security"), true},
		{"another product of the same makers", pkg("java-archive", "spring-web", ""), product("Spring", "Spring Security"), false},
		{"Jenkins itself", pkg("java-archive", "jenkins-core", ""), product("Jenkins Project", "Jenkins"), true},
		{"a jar of a server", pkg("java-archive", "tomcat-coyote", ""), product("Apache Software Foundation", "Apache Tomcat"), true},
		{"a jar with its group", pkg("maven", "org.apache.tomcat:tomcat-coyote", ""), product("Apache Software Foundation", "Apache Tomcat"), true},
		{"Log4Shell's record", pkg("java-archive", "log4j-core", ""), product("Apache Software Foundation", "Apache Log4j2"), true},
		{"a library in a description", pkg("npm", "got", ""), described1("The got package before 12.1.0 for Node.js allows a redirect"), true},
		{"the same words about something else", pkg("npm", "got", ""), described1("Attackers got 12.1.0 to crash"), false},
		{"Go, in a description", pkg("golang", "stdlib", ""), described1("archive/zip in Go before 1.17.8 allows"), true},
		{"a description that mentions it in passing", pkg("deb", "nginx", ""), described1("Foo 1.2 allows attackers to crash it when behind nginx and others"), false},
		{"nothing alike", pkg("deb", "nginx", ""), record(t, "unseen/django/cve-1.json"), false},
	} {
		if got := matches(tt.p, book, tt.r); got != tt.want {
			t.Errorf("%s: %s and %v: got %v", tt.name, tt.p.Name, tt.r.Containers.CNA.Affected[0].Product, got)
		}
	}
}

// described1 is a record with nothing but a description.
func described1(text string) cve.Record {
	r := about("", cve.Affected{Vendor: "n/a", Product: "n/a"})
	r.Containers.CNA.Descriptions = []struct{ Lang, Value string }{{"en", text}}
	return r
}

func TestDotNet(t *testing.T) {
	r := about("", cve.Affected{Vendor: "Microsoft", Product: ".NET 10.0 installed on Linux"})
	for version, want := range map[string]bool{"10.0.4": true, "8.0.1": false} {
		p := collect.Package{Type: "nuget", Name: "Microsoft.NETCore.App.Runtime.linux-x64", Version: version}
		if matches(p, Book{}, r) != want {
			t.Errorf("the runtime %s: want %t", version, want)
		}
	}
}

func TestListed(t *testing.T) {
	ix := NewIndex([]collect.Inventory{{Packages: []collect.Package{
		{Type: "deb", Name: "python3-pip", Source: "python-pip"}, {Type: "pypi", Name: "pip"}, {Type: "npm", Name: "@sigstore/core"},
		{Type: "golang", Name: "helm.sh/helm/v3"}, {Type: "cargo", Name: "pip"},
	}}}, Book{})
	var got []string
	for _, h := range ix.Listed([]string{"python-pip", "other"}, []Library{{"npm", "@sigstore/core"}, {"Go", "helm.sh/helm"}, {"PyPI", "core"}}) {
		got = append(got, h.Package.Name)
	}
	if want := []string{"python3-pip", "@sigstore/core", "helm.sh/helm/v3"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// Each collector and each registry writes some of these its own way.
func TestListedHoweverItsWritten(t *testing.T) {
	const log4j = "org.apache.logging.log4j:log4j-core"
	for _, tt := range []struct {
		kind, name string
		library    Library
		want       bool
	}{
		{"maven", log4j, Library{"Maven", log4j}, true},
		{"java-archive", log4j, Library{"Maven", log4j}, true},
		{"java-archive", "log4j-core", Library{"Maven", log4j}, true}, // it doesn't say whose it is
		{"java-archive", "com.example:log4j-core", Library{"Maven", log4j}, false},
		{"java-archive", "log4j-api", Library{"Maven", log4j}, false},
		{"dotnet", "Newtonsoft.Json", Library{"NuGet", "newtonsoft.json"}, true},
		{"nuget", "Microsoft.NETCore.App.Runtime.linux-x64", Library{"NuGet", "Microsoft.NETCore.App.Runtime.linux-x64"}, true},
		{"python", "ruamel.yaml", Library{"PyPI", "ruamel-yaml"}, true},
		{"pypi", "typing_extensions", Library{"PyPI", "typing-extensions"}, true},
		{"npm", "left.pad", Library{"npm", "left-pad"}, false}, // two different ones there
	} {
		ix := NewIndex([]collect.Inventory{{Packages: []collect.Package{{Type: tt.kind, Name: tt.name}}}}, Book{})
		if got := len(ix.Listed(nil, []Library{tt.library})) > 0; got != tt.want {
			t.Errorf("%s %s for %s: got %t", tt.kind, tt.name, tt.library.Name, got)
		}
	}
}

func TestMatchSaysWhereAndOnce(t *testing.T) {
	systems := []collect.Inventory{
		{Name: "a", Packages: []collect.Package{{Type: "deb", Name: "libssl3", Source: "openssl", Version: "3.0.13-1"}, {Type: "deb", Name: "openssl", Version: "3.0.13-1"}}},
		{Name: "b", Packages: []collect.Package{{Type: "deb", Name: "openssl", Version: "3.5.9-1"}}},
		{Name: "c", Packages: []collect.Package{{Type: "deb", Name: "nginx"}}},
	}
	r := about("", cve.Affected{Vendor: "OpenSSL", Product: "OpenSSL", Versions: []cve.Version{{Version: "3.0.0", Status: "affected", LessThan: "3.0.15"}, {Version: "3.5.0", Status: "affected", LessThan: "3.5.2"}}})
	hits := NewIndex(systems, nil).Match(r)
	var got []string
	for _, h := range hits {
		got = append(got, systems[h.System].Name+" "+h.Package.Name+" "+map[bool]string{true: "fixed", false: "open"}[h.Fixed])
	}
	slices.Sort(got)
	if want := []string{"a libssl3 open", "a openssl open", "b openssl fixed"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// Dropping a system because of its version has to be certain.
func TestPastEveryFix(t *testing.T) {
	below := func(fixes ...string) []cve.Version {
		var out []cve.Version
		for _, f := range fixes {
			out = append(out, cve.Version{Version: "0", Status: "affected", LessThan: f})
		}
		return out
	}
	for _, tt := range []struct {
		version string
		list    []cve.Version
		want    bool
	}{
		{"8.5.12", below("8.2.35", "8.5.12"), true},
		{"9.0.0", below("8.2.35", "8.5.12"), false}, // probably, but see the next one
		{"v0.0.0-20220411220226-7b82a4e95df4", below("0.0.0-20220525230936-793ad666bf5e"), false},
		{"2:8.2.2637-20.el9_1", below("8.2"), false}, // the fix was in 8.2.3923
		{"2.6.10+dfsg-1", below("0.9.34"), false},    // OpenLDAP's version and a fix in LMDB, which comes with it
		{"8.2.35", below("8.2.35", "8.5.12"), false}, // fixed, but a person or Claude has to say so
		{"8.2.35-1~deb12u1", below("8.2.35"), true},
		{"1:3.0.13-0ubuntu3.6", below("3.0.15"), false},
		{"v1.36.8", below("1.36.8"), true},
		{"go1.27.5", below("1.27.5"), true},
		{"2.0.0-rc1", below("2.0.0"), false},
		{"v3.8.2", below("3.0.0-beta4"), true}, // a release is past its own betas
		{"3.0.0", below("v3.0.0-rc.1"), true},
		{"3.0.0-beta5", below("3.0.0-beta4"), false}, // probably, but betas aren't compared
		{"2.9.9", below("3.0.0-beta4"), false},
		{"1.21.0", []cve.Version{{Version: ">= 1.0.0, < 1.21.0", Status: "affected"}}, true},
		{"1.20.9", []cve.Version{{Version: ">= 1.0.0, < 1.21.0", Status: "affected"}}, false},

		{"", below("1.0"), false},
		{"latest", below("1.0"), false},
		{"9.9", nil, false},
		{"9.9", []cve.Version{{Version: "2.11.0", Status: "affected"}}, false},                       // no fix named
		{"9.9", []cve.Version{{Version: "0", Status: "affected", LessThanOrEqual: "2.11.0"}}, false}, // the last one known then
		{"9.9", []cve.Version{{Version: "All versions", Status: "affected"}}, false},
		{"9.9", append(below("1.0"), cve.Version{Version: "unspecified", Status: "affected"}), false},
		{"9.9", []cve.Version{{Version: "1.0", Status: "unaffected"}}, false},
	} {
		if got := PastEveryFix(tt.version, tt.list); got != tt.want {
			t.Errorf("%q against %+v: got %v", tt.version, tt.list, got)
		}
	}
}

type model func(input string) (string, error)

func (m model) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	s, err := m(input)
	return json.RawMessage(s), err
}

func TestLearn(t *testing.T) {
	systems := []collect.Inventory{{Packages: []collect.Package{
		{Type: "deb", Name: "libssl3", Source: "openssl"},
		{Type: "deb", Name: "openssl"},
		{Type: "deb", Name: "nginx"},
		{Type: "npm", Name: "axios"},
		{Type: "kernel", Name: "linux"},
		{Type: "container image", Name: "payroll", Private: true},
		{Type: "golang", Name: "helm.sh/helm/v3"},
		{Type: "golang", Name: "git.example.com/payroll/ledger"}, // might be private, so it stays here
	}}}
	b := Book{"package nginx": {Same: []string{"F5 NGINX"}}}
	keys := b.Unknown(systems)
	if !slices.Equal(keys, []string{"golang helm.sh/helm/v3", "package openssl"}) {
		t.Fatalf("it would ask about %q", keys)
	}
	var asked string
	if err := b.Learn(t.Context(), model(func(in string) (string, error) {
		asked = in
		return `{"packages":[{"package":"package openssl","same":["OpenSSL"],"part_of":[]},{"package":"deb other","same":["x"],"part_of":[]}]}`, nil
	}), keys[1:], 40, 1); err != nil {
		t.Fatal(err)
	}
	if asked != `["package openssl"]` || len(b) != 2 || len(b.Unknown(systems)) != 1 {
		t.Errorf("asked %s, now knows %v", asked, b)
	}
}

// Claude once called PHP something that php-fpm is only part of. Silence is the result of one
// bad answer, so there are two and either will do.
func TestLearnAsksTwice(t *testing.T) {
	b, n := Book{}, 0
	err := b.Learn(t.Context(), model(func(string) (string, error) {
		n++
		if n == 1 {
			return `{"packages":[{"package":"binary thing","same":["thing"],"part_of":["Great Thing"]}]}`, nil
		}
		return `{"packages":[{"package":"binary thing","same":["Great Thing","Thing"],"part_of":[]}]}`, nil
	}), []string{"binary thing"}, 40, 1)
	if got := b["binary thing"].Same; err != nil || n != 2 || !slices.Equal(got, []string{"thing", "Great Thing"}) {
		t.Errorf("asked %d times, got %q, %v", n, got, err)
	}
}

func TestLearnKeepsWhatItGot(t *testing.T) {
	b := Book{}
	err := b.Learn(t.Context(), model(func(in string) (string, error) {
		if strings.Contains(in, "bad") {
			return "", errors.New("usage limit")
		}
		return `{"packages":[{"package":"deb good","same":["Good"],"part_of":[]}]}`, nil
	}), []string{"deb bad", "deb good"}, 1, 1)
	if err == nil || b["deb good"].Same == nil || b["deb bad"].Same != nil {
		t.Errorf("got %v, %v", b, err)
	}
	// one left out of the answer isn't taken as having no other names
	err = b.Learn(t.Context(), model(func(string) (string, error) { return `{"packages":[]}`, nil }), []string{"deb quiet"}, 1, 1)
	if _, known := b["deb quiet"]; err == nil || known {
		t.Errorf("got %v, %v", b, err)
	}
}
