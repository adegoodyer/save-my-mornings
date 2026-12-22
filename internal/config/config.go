// Package config reads smm's settings file. The file says what to check and which logins to
// use and never holds a login itself.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// File is the settings file.
type File struct {
	DefaultProfile string             `yaml:"default_profile"`
	Profiles       map[string]section `yaml:"profiles"`
	Defaults       section            `yaml:"defaults"`
}

// section is a profile or the defaults: groups of settings and, in a profile, the systems.
type section struct {
	Systems []System             `yaml:"systems"`
	Sources []Source             `yaml:"sources"`
	Groups  map[string]yaml.Node `yaml:",inline"`
}

// flat gives the settings by their full names. One that doesn't exist is an error.
func (s section) flat(where string) (map[string]string, error) {
	out := map[string]string{}
	for _, group := range slices.Sorted(maps.Keys(s.Groups)) {
		var values map[string]string
		if n := s.Groups[group]; n.Kind != yaml.MappingNode || n.Decode(&values) != nil {
			if apart(group, "systems") < 3 {
				return nil, fmt.Errorf("in %s: %s isn't a setting. Did you mean systems?", where, group)
			}
			return nil, fmt.Errorf("in %s: %s should be a group of settings, such as claude: { model: sonnet }", where, group)
		}
		for _, name := range slices.Sorted(maps.Keys(values)) {
			key := group + "." + name
			if _, err := Find(key); err != nil {
				return nil, fmt.Errorf("in %s: %w", where, err)
			}
			out[key] = values[name]
		}
	}
	return out, nil
}

// Profile keeps one set of systems and one Claude login apart from the others.
type Profile struct {
	Name    string
	Systems []System
	Sources []Source // beyond those that are built in
	Values  []Value  // every setting, resolved
}

// System is one thing to check. One of the others is set beside its name.
type System struct {
	Name    string `yaml:"name"`
	Cluster string `yaml:"cluster"` // a kubeconfig context
	Machine string `yaml:"machine"` // a name in the SSH config or "local"
	Repo    string `yaml:"repo"`
	Image   string `yaml:"image"`
	// Collector is the server's own kind: a machine that reports by itself. It can't be in a
	// settings file.
	Collector string `yaml:"-" json:"-"`
}

// Source is a project on GitHub whose advisories are followed. Half of them never get a CVE
// number, so the public lists don't have them.
type Source struct {
	GitHub string   `yaml:"github" json:"github"`     // owner/project
	For    []string `yaml:"for" json:"for,omitempty"` // what it's called here, such as an image's name
	Off    bool     `yaml:"off" json:"off,omitempty"` // isn't followed and won't be suggested again
}

var project = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)

func (s Source) valid() error {
	if !project.MatchString(s.GitHub) {
		return fmt.Errorf("%q isn't a project on GitHub, such as argoproj/argo-cd", s.GitHub)
	}
	return nil
}

// Path is where the file is, unless it's told otherwise.
func Path() (string, error) {
	if p := os.Getenv("SMM_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "smm", "config.yaml"), err
}

// Read reads the file. Without one it's empty, which isn't an error.
func Read(file string) (File, error) {
	var f File
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	} else if err != nil {
		return f, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return f, fmt.Errorf("%s: %w", file, err)
	}
	return f, nil
}

// Load reads one profile. With no file there's one empty profile, called default.
func Load(file, profile string) (Profile, error) {
	f, err := Read(file)
	if err != nil {
		return Profile{}, err
	}
	profile = first(profile, os.Getenv("SMM_PROFILE"))
	if len(f.Profiles) == 0 {
		if profile != "" {
			return Profile{}, fmt.Errorf("there's no profile %q, as %s has none", profile, file)
		}
		f.Profiles = map[string]section{"default": {}}
	}
	p, err := f.profile(profile)
	if err != nil {
		return p, fmt.Errorf("%s: %w", file, err)
	}
	return p, nil
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9][\w.-]{0,40}$`)

func (f File) profile(name string) (Profile, error) {
	names := strings.Join(slices.Sorted(maps.Keys(f.Profiles)), ", ")
	name = first(name, f.DefaultProfile)
	if name == "" && len(f.Profiles) == 1 {
		name = names
	}
	s, ok := f.Profiles[name]
	switch {
	case name == "":
		return Profile{}, fmt.Errorf("say which profile with -p or set default_profile. It has %s", names)
	case !ok:
		return Profile{}, fmt.Errorf("there's no profile %q. It has %s", name, names)
	case !profileName.MatchString(name):
		return Profile{}, fmt.Errorf("%q can't be a profile's name, as it's also the name of a folder", name)
	}
	p := Profile{Name: name}
	seen := map[string]bool{}
	for i, s := range s.Systems {
		if err := s.valid(); err != nil {
			return p, fmt.Errorf("system %d of profile %s: %w", i+1, name, err)
		}
		if seen[s.Name] {
			return p, fmt.Errorf("profile %s has two systems called %s", name, s.Name)
		}
		seen[s.Name] = true
		s.Repo = Home(s.Repo)
		p.Systems = append(p.Systems, s)
	}
	followed := map[string]bool{}
	for i, s := range s.Sources {
		if err := s.valid(); err != nil {
			return p, fmt.Errorf("source %d of profile %s: %w", i+1, name, err)
		}
		if k := strings.ToLower(s.GitHub); followed[k] {
			return p, fmt.Errorf("profile %s has %s twice in its sources", name, s.GitHub)
		} else {
			followed[k] = true
		}
		p.Sources = append(p.Sources, s)
	}
	if len(f.Defaults.Systems) > 0 {
		return p, errors.New("defaults has systems. They belong to a profile")
	}
	if len(f.Defaults.Sources) > 0 {
		return p, errors.New("defaults has sources. They belong to a profile")
	}
	own, err := s.flat("profile " + name)
	if err != nil {
		return p, err
	}
	defaults, err := f.Defaults.flat("defaults")
	if err != nil {
		return p, err
	}
	for _, setting := range Settings {
		v, err := resolve(setting, name, own, defaults)
		if err != nil {
			return p, err
		}
		if setting.Key == "claude.config_dir" {
			v.Value = Home(v.Value)
		}
		p.Values = append(p.Values, v)
	}
	p.Values = sorted(p.Values)
	return p, nil
}

func (s System) valid() error {
	kinds := 0
	for _, v := range []string{s.Cluster, s.Machine, s.Repo, s.Image} {
		if v != "" {
			kinds++
		}
	}
	switch {
	case s.Name == "":
		return errors.New("it needs a name")
	case strings.Contains(s.Name, ": "):
		return fmt.Errorf("%q has a colon and a space in it, which smm uses for what's on a cluster", s.Name)
	case kinds != 1:
		return fmt.Errorf("%s needs one of cluster, machine, repo or image", s.Name)
	}
	return nil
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

// Home fills in the ~ at the start of a path.
func Home(path string) string {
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
			known := "isn't a system"
			if p.Name != "" {
				known = "isn't a system in profile " + p.Name
			}
			return nil, fmt.Errorf("%q %s. Use local, ssh:<host>, k8s:<context>, a folder such as ./%s or an image with its tag", a, known, a)
		}
	}
	return out, nil
}

func isFolder(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
