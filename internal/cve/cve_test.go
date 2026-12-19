package cve

import (
	"os"
	"strings"
	"testing"
)

func TestSummary(t *testing.T) {
	for _, tt := range []struct {
		file      string
		want, not []string
	}{
		{"php2shell/cve-1.json", []string{"CVE-2026-109618", "8.2.* up to, not including 8.2.35 affected", "Score: 9.2"}, []string{"unaffected", "Exploitation"}},
		{"php2shell/cve-3.json", []string{"Exploitation, according to CISA: active", "exploited vulnerabilities since 2026-10-26"}, nil},
		{"java4shell/cve-1.json", []string{"Oracle Java SE: 17.0.21.0.3 affected", "Score: 8.1"}, nil},
		{"dirty-wrap/cve-1.json", []string{"net/tls/tls_sw.c", "0 up to, not including 4.20 unaffected", "6.1.195 up to 6.1.* unaffected"}, []string{"d829e9c4112b52f4f00195900fd4c685f61365ab", "Score"}},
	} {
		b, err := os.ReadFile("../../testdata/replay/" + tt.file)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Summary(b)
		if err != nil {
			t.Errorf("%s: %v", tt.file, err)
		}
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", tt.file, w, got)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: has %q", tt.file, n)
			}
		}
	}
}

func TestSummaryRefuses(t *testing.T) {
	for _, s := range []string{"", "{}", `{"cveMetadata":{"cveId":"CVE-2099-1","state":"RESERVED"}}`} {
		if got, err := Summary([]byte(s)); err == nil {
			t.Errorf("%q gave %q", s, got)
		}
	}
}
