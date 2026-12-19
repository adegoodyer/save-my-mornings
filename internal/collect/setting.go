package collect

import (
	"context"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// settingFiles are where the programs that can be asked about keep their settings. Nothing
// else can be read.
var settingFiles = map[string]string{
	"apache":     "/etc/apache2/apache2.conf /etc/apache2/*-enabled/* /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf",
	"bind":       "/etc/bind/named.conf* /etc/named.conf",
	"haproxy":    "/etc/haproxy/haproxy.cfg",
	"mysql":      "/etc/mysql/my.cnf /etc/mysql/*.conf.d/*.cnf /etc/my.cnf /etc/my.cnf.d/*.cnf",
	"nginx":      "/etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*",
	"php":        "/etc/php/*/*/php.ini /etc/php.ini /etc/php.d/*.ini /usr/local/etc/php/php.ini",
	"postgresql": "/etc/postgresql/*/*/postgresql.conf",
	"redis":      "/etc/redis/*.conf /etc/redis.conf /etc/valkey/*.conf",
	"samba":      "/etc/samba/smb.conf",
	"sshd":       "/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf",
}

var (
	settingName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*( [A-Za-z][A-Za-z0-9_.-]*)?$`)
	private     = regexp.MustCompile(`(?i)pass|secret|token|auth|key|cred|user`)
)

// Setting is one setting of a known program.
type Setting struct{ Program, Name string }

// ParseSetting reads "nginx listen". It refuses a program it doesn't know and any setting
// that could hold a password.
func ParseSetting(s string) (Setting, error) {
	program, name, _ := strings.Cut(strings.TrimSpace(s), " ")
	program = strings.ToLower(program)
	if program == "httpd" || program == "apache2" {
		program = "apache"
	}
	switch {
	case settingFiles[program] == "":
		return Setting{}, fmt.Errorf("smm can't read the settings of %q. It can for %s", program, strings.Join(slices.Sorted(maps.Keys(settingFiles)), ", "))
	case len(name) > 60 || !settingName.MatchString(name):
		return Setting{}, fmt.Errorf("%q isn't the name of a setting", name)
	case private.MatchString(name):
		return Setting{}, fmt.Errorf("%s could hold a password, so smm won't read it", name)
	}
	return Setting{program, name}, nil
}

// script prints the lines that set it, without comments. It only reads.
func (s Setting) script() string {
	return `found=; for f in ` + settingFiles[s.Program] + `; do
	[ -f "$f" ] || continue
	if [ -r "$f" ]; then found=1; echo "@read $f"; else echo "@denied $f"; continue; fi
	grep -iE '^[[:space:]]*` + strings.ReplaceAll(s.Name, ".", `\.`) + `([[:space:]=:]|$)' "$f"
	grep -iE '^[[:space:]]*(include|includeoptional|!includedir?)[[:space:]=]' "$f" | sed 's/^/@include /'
done; echo @end`
}

// Setting reads one setting on this machine or on a host over SSH.
func (m Machines) Setting(ctx context.Context, host string, s Setting) (assess.Fact, error) {
	if _, err := ParseSetting(s.Program + " " + s.Name); err != nil {
		return assess.Fact{}, err
	}
	cmd := exec.CommandContext(ctx, "sh", "-s")
	if host != "" {
		var err error
		if cmd, err = m.ssh(ctx, host, "sh -s"); err != nil {
			return assess.Fact{}, err
		}
	}
	cmd.Stdin = strings.NewReader(s.script())
	out, err := cmd.Output()
	if err != nil {
		return assess.Fact{}, fmt.Errorf("reading %s's settings: %w", s.Program, err)
	}
	return s.fact(string(out))
}

func (s Setting) fact(out string) (assess.Fact, error) {
	if !strings.HasSuffix(strings.TrimSpace(out), "@end") {
		return assess.Fact{}, fmt.Errorf("reading %s's settings was cut short", s.Program)
	}
	var lines, read, denied, included []string
	for l := range strings.Lines(out) {
		l = strings.TrimSpace(l)
		if f, ok := strings.CutPrefix(l, "@read "); ok {
			read = append(read, f)
		} else if f, ok := strings.CutPrefix(l, "@denied "); ok {
			denied = append(denied, f)
		} else if f, ok := strings.CutPrefix(l, "@include "); ok {
			included = append(included, strings.Join(strings.Fields(f), " "))
		} else if l != "" && l != "@end" && len(lines) < 20 {
			lines = append(lines, redact(l))
		}
	}
	text := ""
	switch {
	case len(lines) > 0:
		text = fmt.Sprintf("%s's settings have: %s", s.Program, strings.Join(slices.Compact(lines), " | "))
	case len(read) == 0 && len(denied) == 0:
		text = fmt.Sprintf("%s has no settings file in the usual places, so whether %s is set isn't known", s.Program, s.Name)
	default:
		// not "so it's off": it may be set in a file that nobody looked in
		text = fmt.Sprintf("%s isn't set in %s", s.Name, strings.Join(read, ", "))
		slices.Sort(included)
		if len(included) > 0 {
			text += ". Those files also have: " + strings.Join(slices.Compact(included), " | ")
		}
	}
	if len(denied) > 0 {
		text += ". Not allowed to read " + strings.Join(denied, ", ")
	}
	return assess.Fact{Kind: "setting", Text: text}, nil
}
