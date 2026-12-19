package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSetting(t *testing.T) {
	for in, want := range map[string]Setting{"nginx listen": {"nginx", "listen"}, "httpd TraceEnable": {"apache", "TraceEnable"}, "samba vfs objects": {"samba", "vfs objects"}} {
		if got, err := ParseSetting(in); err != nil || got != want {
			t.Errorf("%s: got %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "nginx", "bash history", "nginx ssl_password_file", "redis requirepass", "postgresql user", "nginx listen'; rm -rf / #", "nginx $(id)", "nginx a\nb", "nginx ../../etc/shadow", "nginx .*", "/etc/shadow root",
	} {
		if got, err := ParseSetting(in); err == nil {
			t.Errorf("took %q as %+v", in, got)
		}
	}
}

// The script is run for real, with its usual places moved to a folder of our own.
func settingIn(t *testing.T, files map[string]string, s string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, files)
	was := settingFiles["nginx"]
	settingFiles["nginx"] = strings.ReplaceAll(was, "/etc/nginx", filepath.Join(dir, "nginx"))
	defer func() { settingFiles["nginx"] = was }()
	what, err := ParseSetting(s)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Machines{}.Setting(t.Context(), "", what)
	if err != nil || f.Kind != "setting" {
		t.Fatalf("got %+v, %v", f, err)
	}
	return strings.ReplaceAll(f.Text, dir, "")
}

func TestSetting(t *testing.T) {
	conf := map[string]string{
		"nginx/nginx.conf":       "# listen 1 quic;\nhttp {\n  include /opt/more/*.conf;\n  proxy_set_header Authorization \"token=hunter2\";\n}\n",
		"nginx/conf.d/shop.conf": "server {\n  listen 443 ssl;\n  listen_backlog 5;\n  listen 443 quic reuseport;\n}\n",
	}
	if got, want := settingIn(t, conf, "nginx listen"), "nginx's settings have: listen 443 ssl; | listen 443 quic reuseport;"; got != want {
		t.Errorf("got %q", got)
	}
	// a file that it includes may have it, so "it isn't set" would be a wrong all-clear
	if got := settingIn(t, conf, "nginx http3"); got != "http3 isn't set in /nginx/nginx.conf, /nginx/conf.d/shop.conf. Those files also have: include /opt/more/*.conf;" {
		t.Errorf("got %q", got)
	}
	if got := settingIn(t, conf, "nginx proxy_set_header"); strings.Contains(got, "hunter2") {
		t.Errorf("a token got out: %q", got)
	}
	if got := settingIn(t, nil, "nginx listen"); !strings.Contains(got, "isn't known") {
		t.Errorf("with no nginx: %q", got)
	}
}

func TestSettingThatCantBeRead(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read anything")
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(f, []byte("listen 1;"), 0); err != nil {
		t.Fatal(err)
	}
	was := settingFiles["nginx"]
	settingFiles["nginx"] = f
	t.Cleanup(func() { settingFiles["nginx"] = was })
	got, err := Machines{}.Setting(t.Context(), "", Setting{"nginx", "listen"})
	if err != nil || !strings.Contains(got.Text, "Not allowed to read "+f) {
		t.Errorf("got %+v, %v", got, err)
	}
}
