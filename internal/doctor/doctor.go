// Package doctor finds what would stop smm from working and says how to fix it. It only looks.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/config"
)

// State is how something is doing.
type State string

const (
	Fine    State = "ok"
	Warning State = "warning" // it works, but not as well as it could
	Broken  State = "broken"
)

// Finding is one thing that was looked at.
type Finding struct {
	Area  string `json:"area"`
	State State  `json:"state"`
	Text  string `json:"text"`
	Fix   string `json:"fix,omitempty"`
}

// Outside is what the doctor needs from the machine it's on, so that tests can replace it.
type Outside struct {
	// Run runs a command and gives what it printed, with its errors in the error.
	Run func(ctx context.Context, env []string, name string, args ...string) (string, error)
	// Reach says whether a web address answers.
	Reach func(ctx context.Context, address string) error
	Now   func() time.Time
}

// Patient is what's looked at.
type Patient struct {
	File    string // the settings file
	Profile config.Profile
	Problem error // why the settings couldn't be read
	// Checked is when the last check finished. It's zero if there hasn't been one.
	Checked time.Time
	Store   error // why the database couldn't be opened
	Dir     string
	Pending int
}

// Sites are what a check can't do without.
var Sites = map[string]string{
	"the CVE list":               "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/README.md",
	"OSV":                        "https://api.osv.dev/v1/vulns/CVE-2021-44228",
	"Debian's tracker":           "https://security-tracker.debian.org/tracker/CVE-2021-44228",
	"Ubuntu's security pages":    "https://ubuntu.com/security/cves.json?limit=1",
	"CISA's list of attacks":     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	"Red Hat's security records": "https://security.access.redhat.com/data/csaf/v2/vex/2021/cve-2021-44228.json",
}

// Examine looks at everything, side by side. The order of what it finds is always the same.
func Examine(ctx context.Context, p Patient, o Outside) []Finding {
	jobs := []func() []Finding{func() []Finding { return settings(p) }}
	if p.Problem == nil {
		jobs = append(jobs, func() []Finding { return []Finding{claude(ctx, p, o)} })
		uses := func(is func(config.System) bool) bool { return slices.ContainsFunc(p.Profile.Systems, is) }
		if uses(func(s config.System) bool { return s.Repo != "" || s.Image != "" }) {
			jobs = append(jobs, func() []Finding { return []Finding{syft(ctx, o)} })
		}
		for _, s := range p.Profile.Systems {
			jobs = append(jobs, func() []Finding { return system(ctx, s, o) })
		}
		jobs = append(jobs, func() []Finding { return checks(p, o) })
	}
	for _, name := range slices.Sorted(keys(Sites)) {
		jobs = append(jobs, func() []Finding { return []Finding{site(ctx, name, Sites[name], o)} })
	}
	found := make([][]Finding, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Go(func() { found[i] = job() })
	}
	wg.Wait()
	return slices.Concat(found...)
}

func keys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func settings(p Patient) []Finding {
	if p.Problem != nil {
		return []Finding{{"settings", Broken, p.Problem.Error(), "correct it in " + p.File}}
	}
	if _, err := os.Stat(p.File); errors.Is(err, fs.ErrNotExist) {
		return []Finding{{"settings", Broken, "there's no settings file", "run: smm config init"}}
	}
	out := []Finding{{"settings", Fine, fmt.Sprintf("profile %s in %s, with %d systems", p.Profile.Name, p.File, len(p.Profile.Systems)), ""}}
	if len(p.Profile.Systems) == 0 {
		out[0] = Finding{"settings", Broken, fmt.Sprintf("profile %s has no systems", p.Profile.Name), "add one, such as: smm config add laptop local"}
	}
	if info, err := os.Stat(p.File); err == nil && info.Mode().Perm()&0o022 != 0 {
		out = append(out, Finding{"settings", Warning, "others on this machine can change the settings file", "run: chmod go-w " + p.File})
	}
	return out
}

func claude(ctx context.Context, p Patient, o Outside) Finding {
	dir := p.Profile.Get("claude.config_dir")
	var env []string
	login := "run: claude, then /login"
	if dir != "" {
		env = []string{"CLAUDE_CONFIG_DIR=" + dir}
		login = fmt.Sprintf("run: CLAUDE_CONFIG_DIR=%s claude, then /login", dir)
		if _, err := os.Stat(dir); err != nil {
			return Finding{"claude", Broken, "claude.config_dir is " + dir + ", which isn't there", login}
		}
	}
	version, err := o.Run(ctx, env, "claude", "--version")
	if missing(err) {
		return Finding{"claude", Broken, "Claude Code isn't installed or isn't on the PATH", "see https://code.claude.com/docs/en/setup"}
	} else if err != nil {
		return Finding{"claude", Broken, "claude doesn't start: " + err.Error(), "see https://code.claude.com/docs/en/troubleshooting"}
	}
	version, _, _ = strings.Cut(strings.TrimSpace(version), " ")
	// it exits with an error when nobody is logged in but still says so
	said, err := o.Run(ctx, env, "claude", "auth", "status", "--json")
	var s struct {
		LoggedIn *bool `json:"loggedIn"`
	}
	if json.Unmarshal([]byte(said), &s) != nil || s.LoggedIn == nil {
		why := "it didn't say"
		if err != nil {
			why = err.Error()
		}
		return Finding{"claude", Warning, fmt.Sprintf("Claude Code %s, but whether it's logged in isn't known: %s", version, why), "update it with: claude update"}
	}
	if !*s.LoggedIn {
		return Finding{"claude", Broken, "Claude Code isn't logged in", login}
	}
	return Finding{"claude", Fine, "Claude Code " + version + ", logged in", ""}
}

func syft(ctx context.Context, o Outside) Finding {
	said, err := o.Run(ctx, nil, "syft", "version")
	if missing(err) {
		return Finding{"syft", Broken, "Syft isn't installed or isn't on the PATH. Images and repositories need it", "see https://github.com/anchore/syft#installation"}
	} else if err != nil {
		return Finding{"syft", Broken, "syft doesn't start: " + err.Error(), "see https://github.com/anchore/syft#installation"}
	}
	version := ""
	if m := regexp.MustCompile(`(?m)^Version:\s*(\S+)`).FindStringSubmatch(said); m != nil {
		version = " " + m[1]
	}
	return Finding{"syft", Fine, "Syft" + version, ""}
}

func system(ctx context.Context, s config.System, o Outside) []Finding {
	at := func(state State, text, fix string) []Finding { return []Finding{{s.Name, state, text, fix}} }
	switch {
	case s.Cluster != "":
		return cluster(ctx, s, o)
	case s.Machine == "local":
		return at(Fine, "this machine", "")
	case s.Machine != "":
		// the way smm check does it, from a timer with nobody there to type a password
		_, err := o.Run(ctx, nil, "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", s.Machine, "true")
		switch {
		case missing(err):
			return at(Broken, "ssh isn't installed", "install an SSH client")
		case err != nil && strings.Contains(err.Error(), "Permission denied"):
			return at(Broken, "it refused the SSH login: "+err.Error(), "add your key with: ssh-copy-id "+s.Machine+". A key with a passphrase also needs: ssh-add")
		case err != nil && strings.Contains(err.Error(), "Host key verification failed"):
			return at(Broken, "its SSH host key isn't known", "run: ssh "+s.Machine+". Check the key before you accept it")
		case err != nil:
			return at(Broken, "it can't be reached over SSH: "+err.Error(), "try: ssh "+s.Machine)
		}
		return at(Fine, "reached over SSH", "")
	case s.Repo != "":
		if info, err := os.Stat(s.Repo); err != nil || !info.IsDir() {
			return at(Broken, "there's no folder "+s.Repo, "correct it with: smm config remove "+s.Name+", then: smm config add "+s.Name+" <folder>")
		}
		return at(Fine, "the folder is there", "")
	}
	return at(Fine, "an image. It isn't pulled to try it", "")
}

func cluster(ctx context.Context, s config.System, o Outside) []Finding {
	kubectl := func(args ...string) (string, error) {
		return o.Run(ctx, nil, "kubectl", append([]string{"--context", s.Cluster, "--request-timeout=15s"}, args...)...)
	}
	_, err := kubectl("get", "nodes", "--output=name")
	switch {
	case missing(err):
		return []Finding{{s.Name, Broken, "kubectl isn't installed or isn't on the PATH", "see https://kubernetes.io/docs/tasks/tools"}}
	case err != nil && (strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "context was not found")):
		return []Finding{{s.Name, Broken, "your kubeconfig has no context " + s.Cluster, "see yours with: kubectl config get-contexts"}}
	case err != nil:
		return []Finding{{s.Name, Broken, "the cluster can't be read: " + err.Error(), "try: kubectl --context " + s.Cluster + " get nodes"}}
	}
	out := []Finding{{s.Name, Fine, "the cluster answers", ""}}
	// one is enough to show that it's there and may be read
	said, err := kubectl("get", "--raw", "/apis/aquasecurity.github.io/v1alpha1/sbomreports?limit=1")
	var lists struct{ Items []json.RawMessage }
	if err == nil {
		err = json.Unmarshal([]byte(said), &lists)
	}
	const operator = "install Trivy Operator with its SBOM reports on: https://aquasecurity.github.io/trivy-operator"
	switch {
	case err != nil && (strings.Contains(err.Error(), "NotFound") || strings.Contains(err.Error(), "could not find")):
		out = append(out, Finding{s.Name, Warning, "it has no Trivy Operator, so what's inside its containers isn't known", operator})
	case err != nil:
		out = append(out, Finding{s.Name, Warning, "Trivy Operator's package lists can't be read, so what's inside its containers isn't known: " + err.Error(), "your login needs to be able to list sbomreports"})
	case len(lists.Items) == 0:
		out = append(out, Finding{s.Name, Warning, "Trivy Operator hasn't made any package lists, so what's inside its containers isn't known", operator})
	}
	return out
}

func site(ctx context.Context, name, address string, o Outside) Finding {
	if err := o.Reach(ctx, address); err != nil {
		return Finding{"sources", Warning, name + " can't be reached: " + err.Error(), "check the network, a proxy or a firewall. It may only be down"}
	}
	return Finding{"sources", Fine, name, ""}
}

func checks(p Patient, o Outside) []Finding {
	if p.Store != nil {
		return []Finding{{"checks", Broken, "the database can't be opened: " + p.Store.Error(), "if a newer smm made it, install that one"}}
	}
	var out []Finding
	if info, err := os.Stat(p.Dir); err == nil && info.Mode().Perm()&0o077 != 0 {
		out = append(out, Finding{"checks", Warning, "others on this machine can read what smm found", "run: chmod 700 " + p.Dir})
	}
	if p.Pending > 0 {
		out = append(out, Finding{"checks", Warning, fmt.Sprintf("%d CVEs matched but weren't assessed", p.Pending), "run: smm check. If you've set claude.daily_limit, it may be too low"})
	}
	since := o.Now().Sub(p.Checked)
	switch {
	case p.Checked.IsZero():
		out = append(out, Finding{"checks", Warning, "nothing has been checked yet", "run: smm check"})
	case since > p.Profile.Lasting("fresh_for.checks"):
		out = append(out, Finding{"checks", Warning, fmt.Sprintf("the last check was %d hours ago", int(since.Hours())), "run: smm check. To run it every morning, see https://github.com/adegoodyer/save-my-mornings/blob/master/docs/configuration.md#running-a-check-every-morning"})
	default:
		out = append(out, Finding{"checks", Fine, "the last one finished on " + p.Checked.Local().Format("2 January at 15:04"), ""})
	}
	return out
}
