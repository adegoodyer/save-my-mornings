// Package config reads smm's settings file. The file says what to check and which logins to
// use and never holds a login itself.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// Config is the settings file.
type Config struct {
	DefaultProfile string             `yaml:"default_profile"`
	Profiles       map[string]Profile `yaml:"profiles"`
	Defaults       Settings           `yaml:"defaults"`
}

// Profile keeps one set of systems and one Claude login apart from the others.
type Profile struct {
	Name     string   `yaml:"-"`
	Systems  []System `yaml:"systems"`
	Settings `yaml:",inline"`
}

// Settings can be in a profile or in defaults.
type Settings struct {
	Claude Claude `yaml:"claude"`
	// what nothing uses yet is accepted all the same, as it's documented
	FreshFor map[string]any    `yaml:"fresh_for"`
	Keep     map[string]string `yaml:"keep"`
	Find     map[string]string `yaml:"find"`
}

// Claude is how to run it.
type Claude struct {
	ConfigDir  string        `yaml:"config_dir"`
	Model      string        `yaml:"model"`
	Parallel   int           `yaml:"parallel"`
	Timeout    time.Duration `yaml:"timeout"`
	DailyLimit int           `yaml:"daily_limit"` // calls that checks may make
	ReadSource bool          `yaml:"read_source"` // for later
}

// System is one thing to check. One of the others is set beside its name.
type System struct {
	Name    string `yaml:"name"`
	Cluster string `yaml:"cluster"` // a kubeconfig context
	Machine string `yaml:"machine"` // a name in the SSH config or "local"
	Repo    string `yaml:"repo"`
	Image   string `yaml:"image"`
}

// Path is where the file is, unless it's told otherwise.
func Path() (string, error) {
	if p := os.Getenv("SMM_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "smm", "config.yaml"), err
}

// Load reads one profile. With no file there's one empty profile, called default.
func Load(file, profile string) (Profile, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		if profile != "" {
			return Profile{}, fmt.Errorf("there's no profile %q, as there's no %s", profile, file)
		}
		return Profile{Name: "default"}.filled(Settings{})
	} else if err != nil {
		return Profile{}, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Profile{}, fmt.Errorf("%s: %w", file, err)
	}
	name := profile
	if name == "" {
		name = c.DefaultProfile
	}
	if name == "" && len(c.Profiles) == 1 {
		for name = range c.Profiles {
		}
	}
	p, ok := c.Profiles[name]
	switch {
	case name == "":
		return Profile{}, fmt.Errorf("%s: say which profile with -p, or set default_profile", file)
	case !ok:
		return Profile{}, fmt.Errorf("%s has no profile %q. It has %s", file, name, strings.Join(slices.Sorted(maps.Keys(c.Profiles)), ", "))
	}
	p.Name = name
	seen := map[string]bool{}
	for i, s := range p.Systems {
		kinds := 0
		for _, v := range []string{s.Cluster, s.Machine, s.Repo, s.Image} {
			if v != "" {
				kinds++
			}
		}
		if s.Name == "" || kinds != 1 || seen[s.Name] {
			return Profile{}, fmt.Errorf("%s: system %d (%q) in %s needs a name of its own and one of cluster, machine, repo or image", file, i+1, s.Name, name)
		}
		seen[s.Name] = true
		p.Systems[i].Repo = home(s.Repo)
	}
	return p.filled(c.Defaults)
}

// filled takes what a profile doesn't set from the defaults, then from what's built in.
func (p Profile) filled(d Settings) (Profile, error) {
	c := &p.Claude
	c.ConfigDir = home(first(c.ConfigDir, d.Claude.ConfigDir))
	c.Model = first(c.Model, d.Claude.Model, "sonnet")
	c.Parallel = first(c.Parallel, d.Claude.Parallel, 8)
	c.Timeout = first(c.Timeout, d.Claude.Timeout, 2*time.Minute)
	c.DailyLimit = first(c.DailyLimit, d.Claude.DailyLimit, 500)
	for k, v := range d.Keep {
		p.Keep = with(p.Keep, k, v)
	}
	for k, v := range d.Find {
		p.Find = with(p.Find, k, v)
	}
	for _, v := range []string{p.Find["catch_up"], p.Keep["runs"]} {
		if _, err := Duration(v); v != "" && err != nil {
			return p, err
		}
	}
	if c.Parallel < 1 || c.Parallel > 16 {
		return p, fmt.Errorf("claude.parallel is %d. It has to be from 1 to 16", c.Parallel)
	}
	if c.Timeout < 10*time.Second {
		return p, fmt.Errorf("claude.timeout is %s, which is too short for an answer", c.Timeout)
	}
	return p, nil
}

func first[T comparable](vs ...T) T {
	var zero T
	for _, v := range vs {
		if v != zero {
			return v
		}
	}
	return zero
}

func home(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if dir, err := os.UserHomeDir(); err == nil {
			return filepath.Join(dir, rest)
		}
	}
	return path
}

// Pick turns what was typed into systems: a name from the profile or where something is.
// With nothing typed it's all of the profile's.
func (p Profile) Pick(args []string) ([]System, error) {
	if len(args) == 0 {
		return p.Systems, nil
	}
	var out []System
	for _, a := range args {
		i := slices.IndexFunc(p.Systems, func(s System) bool { return s.Name == a })
		switch host, isHost := strings.CutPrefix(a, "ssh:"); {
		case i >= 0:
			out = append(out, p.Systems[i])
		case a == "local":
			out = append(out, System{Name: "this machine", Machine: "local"})
		case isHost:
			out = append(out, System{Name: host, Machine: host})
		case strings.HasPrefix(a, "k8s:"):
			out = append(out, System{Name: a[4:], Cluster: a[4:]})
		case isFolder(a):
			out = append(out, System{Name: a, Repo: a})
		case strings.HasPrefix(a, "."), strings.HasPrefix(a, "/"), strings.HasPrefix(a, "~"):
			return nil, fmt.Errorf("there's no folder %s", a)
		case strings.ContainsAny(a, ":/"):
			out = append(out, System{Name: a, Image: a})
		default:
			return nil, fmt.Errorf("%q isn't a system in profile %s. To name one directly use local, ssh:<host>, k8s:<context>, a folder such as ./%s or an image with its tag", a, p.Name, a)
		}
	}
	return out, nil
}

func isFolder(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func with(m map[string]string, k, v string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	if _, set := m[k]; !set {
		m[k] = v
	}
	return m
}

// CatchUp is how far back the first check looks.
func (p Profile) CatchUp() time.Duration { return p.lasting(p.Find["catch_up"], 2*24*time.Hour) }

// KeepRuns is how long to remember what each check did.
func (p Profile) KeepRuns() time.Duration { return p.lasting(p.Keep["runs"], 90*24*time.Hour) }

func (p Profile) lasting(s string, fallback time.Duration) time.Duration {
	if d, err := Duration(s); err == nil {
		return d
	}
	return fallback
}

// Duration reads a time such as 7d or 12h.
func Duration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err == nil && n > 0 && n < 10_000 {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	} else if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d, nil
	}
	return 0, fmt.Errorf("%q isn't a length of time, such as 7d or 12h", s)
}
