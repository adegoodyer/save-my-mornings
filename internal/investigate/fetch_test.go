package investigate

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestOnlyPublicAddresses(t *testing.T) {
	for a, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "172.16.0.1": false, "169.254.169.254": false,
		"100.100.1.1": false, "0.0.0.0": false, "::1": false, "fd00::1": false, "fe80::1": false, "::ffff:10.0.0.1": false, "224.0.0.1": false,
		"64:ff9b::a00:1": false,
	} {
		if got := public(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: got %v", a, got)
		}
	}
	// by name and after the name is looked up
	w := NewWeb(t.TempDir(), 0)
	if _, err := w.Get(t.Context(), "https://localhost/"); err == nil || !strings.Contains(err.Error(), "isn't a public address") {
		t.Errorf("localhost: %v", err)
	}
}

func TestOnlyOrdinaryAddresses(t *testing.T) {
	for s, want := range map[string]bool{
		"https://example.com/a": true, "https://example.com:443/": true,
		"http://example.com/": false, "file:///etc/passwd": false, "https://user:pass@example.com/": false, "https://example.com:8443/": false, "https:///x": false,
	} {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkURL(u) == nil; got != want {
			t.Errorf("%s: got %v", s, got)
		}
	}
}
