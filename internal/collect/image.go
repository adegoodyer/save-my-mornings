package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// settings that can turn a weak part on or off. Others may hold secrets, so they're left out.
var settings = []string{
	"GODEBUG", "JAVA_OPTS", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "NODE_ENV", "NODE_OPTIONS",
	"PHP_INI_SCAN_DIR", "PYTHONOPTIMIZE", "RUBYOPT",
}

// Image reads a container image, from the local container engine or its registry, with the
// registry login already on the machine.
func (s Syft) Image(ctx context.Context, ref string) (Inventory, error) {
	return s.image(ctx, ref, ref)
}

// image scans source, which is ref or where to find it, such as docker:<image ID> for one that's
// already on this machine.
func (s Syft) image(ctx context.Context, source, ref string) (Inventory, error) {
	if strings.HasPrefix(source, "-") {
		return Inventory{}, fmt.Errorf("%q isn't an image", source)
	}
	r, err := s.scan(ctx, source)
	if err != nil {
		return Inventory{}, err
	}
	inv := Inventory{Name: ref, Collected: time.Now(), OS: r.Distro.PrettyName, Packages: r.packages()}
	if len(inv.Packages) == 0 {
		inv.Gaps = append(inv.Gaps, "no packages were recognised in the image")
	}
	inv.Packages = append(inv.Packages, itself(ref))
	inv.Context = append(inv.Context, assess.Fact{Kind: "os", Text: imageOS(inv, r.Source.Metadata.Architecture)})

	var c struct {
		Config struct {
			Entrypoint, Cmd, Env []string
			ExposedPorts         map[string]struct{}
			User                 string
		}
	}
	if len(r.Source.Metadata.Config) == 0 {
		return inv, nil
	}
	if err := json.Unmarshal(r.Source.Metadata.Config, &c); err != nil {
		return Inventory{}, fmt.Errorf("the image's config: %w", err)
	}
	add := func(kind, format string, a ...any) {
		inv.Context = append(inv.Context, assess.Fact{Kind: kind, Text: redact(fmt.Sprintf(format, a...))})
	}
	if start := slices.Concat(c.Config.Entrypoint, c.Config.Cmd); len(start) > 0 {
		add("command", "unless it's told otherwise, the image starts: %s", strings.Join(start, " "))
	}
	if len(c.Config.ExposedPorts) > 0 {
		add("command", "the image says it listens on %s. That isn't proof of who can reach it", strings.Join(slices.Sorted(maps.Keys(c.Config.ExposedPorts)), ", "))
	}
	for _, e := range c.Config.Env {
		if key, _, _ := strings.Cut(e, "="); slices.Contains(settings, key) {
			add("setting", "%s", e)
		}
	}
	return inv, nil
}

// itself is the image as a package. The main program is often missing from the list of
// what's in it: Traefik's image doesn't list Traefik.
func itself(ref string) Package {
	name, digest, _ := strings.Cut(ref, "@")
	tag := ""
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, tag = name[:i], name[i+1:]
	}
	p := Package{Name: path.Base(name), Version: tag, Type: "container image", Note: "named and numbered by whoever built it", Private: publicName(ref) != ref}
	if !p.Private {
		p.Ref = name
	}
	if tag == "" && digest != "" {
		p.Note += ", with no version in its name"
	}
	return p
}

// imageOS names the system and its C library, which some faults depend on.
func imageOS(inv Inventory, arch string) string {
	os := inv.OS
	if os == "" {
		os = "no distribution found"
	}
	if arch != "" {
		os += ", " + arch
	}
	if p := cLibrary(inv.Packages); p != nil {
		return fmt.Sprintf("%s, C library %s %s", os, p.Name, p.Version)
	}
	return os
}

func cLibrary(all []Package) *Package {
	i := slices.IndexFunc(all, func(p Package) bool { return slices.Contains([]string{"musl", "glibc", "libc6"}, p.Name) })
	if i < 0 {
		return nil
	}
	return &all[i]
}
