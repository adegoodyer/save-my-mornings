package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/registry"
)

// Syft runs the syft command, which finds the packages.
type Syft struct {
	Command string // default "syft"
	// Login gives the login for a registry's address, nil if there's none to give. Only FromRegistry
	// asks. Without it, the logins in Docker's config file are all there is.
	Login func(ctx context.Context, registry string) (*registry.Login, error)

	env []string // more variables for one scan
}

// report is the part of Syft's own JSON that's used here.
type report struct {
	Artifacts []struct {
		Name, Version, Type string
		Locations           []struct{ Path string }
		Metadata            json.RawMessage
	}
	Source struct {
		Metadata struct {
			ManifestDigest, Architecture string
			Config                       []byte // the image's config, as JSON
		}
	}
	Distro struct{ ID, Name, PrettyName string }
}

func (s Syft) scan(ctx context.Context, args ...string) (report, error) {
	var r report
	command := s.Command
	if command == "" {
		command = "syft"
	}
	cmd := exec.CommandContext(ctx, command, append([]string{"scan", "--output", "syft-json"}, args...)...)
	// Syft leaves npm's development packages out unless asked. A development server that's
	// open to the network is worth knowing about.
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false", "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true")
	cmd.Env = append(cmd.Env, s.env...)
	// It also obeys a .syft.yaml in the folder it runs in, so a repo could hide packages
	// from its own scan. An empty folder has none.
	dir, err := os.MkdirTemp("", "smm-")
	if err != nil {
		return r, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return r, errors.New("syft isn't installed: see https://github.com/anchore/syft#installation")
		}
		return r, fmt.Errorf("syft: %w: %s", err, lastLine(complaint(stderr.String())))
	}
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		return r, fmt.Errorf("syft's output: %w", err)
	}
	return r, nil
}

var sourceRPM = regexp.MustCompile(`-[^-]+-[^-]+\.src\.rpm$`)

// packages turns Syft's list into ours: one entry for each name and version.
func (r report) packages() []Package {
	var out []Package
	index := map[string]int{}
	for _, a := range r.Artifacts {
		if a.Name == "" {
			continue
		}
		p := Package{Name: a.Name, Version: a.Version, Type: a.Type}
		var m struct {
			Source, SourceVersion, Maintainer, OriginPackage, SourceRpm, Vendor string
			Release                                                             json.RawMessage // a word for an rpm, an object for Java
			PomProperties, PomProject                                           struct{ GroupID string }
		}
		if json.Unmarshal(a.Metadata, &m) == nil { // some kinds have another shape, or none
			switch a.Type {
			case "deb":
				p.Source, p.SourceVersion, p.Packager = m.Source, m.SourceVersion, person(m.Maintainer)
			case "apk":
				p.Source, p.Packager = m.OriginPackage, person(m.Maintainer)
			case "rpm":
				p.Source, p.Packager = sourceRPM.ReplaceAllString(m.SourceRpm, ""), m.Vendor
			case "java-archive": // only what the jar says itself, as Syft guesses the rest
				if group := cmp.Or(m.PomProperties.GroupID, m.PomProject.GroupID); group != "" {
					p.Name = group + ":" + a.Name
				}
			case "binary":
				var r struct{ Implementor string }
				_ = json.Unmarshal(m.Release, &r)
				p.Packager = r.Implementor
			}
		}
		for _, l := range a.Locations {
			if path := strings.TrimPrefix(l.Path, "/"); !slices.Contains(p.Paths, path) {
				p.Paths = append(p.Paths, path)
			}
		}
		key := p.Type + "\x00" + p.Name + "\x00" + p.Version
		if i, seen := index[key]; seen {
			for _, path := range p.Paths {
				if !slices.Contains(out[i].Paths, path) {
					out[i].Paths = append(out[i].Paths, path)
				}
			}
			continue
		}
		index[key] = len(out)
		out = append(out, p)
	}
	return out
}

// person drops the email address from "Name <address>".
func person(s string) string {
	n, _, _ := strings.Cut(s, " <")
	return strings.TrimSpace(n)
}

var colour = regexp.MustCompile("\x1b\\[[0-9;]*m")

// complaint is what Syft gave as its error, without the warnings before it.
func complaint(s string) string {
	s = colour.ReplaceAllString(s, "")
	if i := strings.LastIndex(s, " ERROR "); i >= 0 {
		s = s[i+len(" ERROR "):]
	}
	return s
}

// registrySays are the errors that registries give, by the names every registry uses for them.
var registrySays = []struct{ code, means string }{
	{"TOOMANYREQUESTS", "the registry limits how much can be downloaded and that's used up for now"},
	{"MANIFEST_UNKNOWN", "the registry doesn't have it, as when it was built or loaded on the node itself"},
	{"NAME_UNKNOWN", "the registry doesn't have it, as when it was built or loaded on the node itself"},
	{"UNAUTHORIZED", "the registry needs a login that may read it"},
	{"DENIED", "the registry needs a login that may read it"},
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
