// Package collect finds out what a system runs. It only reads.
package collect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Inventory is what one system runs.
type Inventory struct {
	Name      string
	Collected time.Time
	OS        string // such as "Debian GNU/Linux 13 (trixie)"; empty for a repo
	Packages  []Package
	Context   []assess.Fact // facts that bear on every vulnerability
	Settings  string        // changes when the settings in its facts do. Empty if it has none that are known
	SawSnaps  bool          // the list has every snap, so if it has none there are none
	Kernel    *Kernel       // nil when it has none of its own, such as a container
	Gaps      []string      // what couldn't be read, so that finding nothing isn't taken for safe
	// Image is the key of the image whose packages it has too, when they're sent apart from it
	Image string `json:",omitempty"`

	shortLived bool         // it comes and goes by itself, such as a CI job
	runs       RunningImage // the container's image. Empty for anything else
}

// Kernel is the Linux kernel that's running.
type Kernel struct {
	Version string
	// Modules says how the code in each folder of the kernel's source is used. It's empty
	// when that couldn't be read.
	Modules map[string]Use
	// Refused are modules that the kernel itself won't load until it's started in another way.
	// "every module" means all that aren't loaded yet.
	Refused []string `json:",omitempty"`
	// Told is what modprobe was told not to load, by folder. That has failed before, as another
	// way of loading it may not ask modprobe.
	Told map[string]string `json:",omitempty"`
}

// Use is how a part of the kernel is used.
type Use string

const (
	InUse      Use = "in use"          // loaded, or built in
	Loadable   Use = "could be loaded" // even if modprobe is told not to: that has failed before
	NoHardware Use = "no hardware"     // a driver that isn't loaded
	Refused    Use = "refused"         // not loaded and the kernel won't load it, whoever asks
)

// Package is one piece of software.
type Package struct {
	Name    string
	Ref     string // a public image's whole name, without its tag
	Version string // empty when it isn't known
	Type    string // deb, rpm, apk, npm, go-module, binary, ...
	Source  string // the source package it's built from, if it has another name
	// SourceVersion is the source package's, when it isn't the same: fixes are listed by it.
	SourceVersion string
	Packager      string // who built it
	Paths         []string
	Dev           bool   // only a development dependency
	Private       bool   // from a private registry, so its name stays here
	Note          string // anything else worth knowing
}

// Named reports whether the package, or its source package, has one of the names.
func (p Package) Named(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, p.Name) || strings.EqualFold(n, p.Source) })
}

// Facts gives the packages that match, with their relatives and the context they need to be
// judged in.
func (i Inventory) Facts(match func(Package) bool) []assess.Fact {
	var facts []assess.Fact
	var matched []Package
	for _, p := range i.Packages {
		if match(p) {
			matched = append(matched, p)
			facts = append(facts, assess.Fact{Kind: "package", Text: p.describe(i.OS)})
		}
	}
	if len(facts) == 0 {
		return nil
	}
	return slices.Concat(facts, i.related(matched), i.Context)
}

func (p Package) describe(os string) string {
	version := p.Version
	if version == "" {
		version = "(version not known)"
	}
	var about []string
	add := func(format string, a ...any) { about = append(about, fmt.Sprintf(format, a...)) }
	switch p.Type {
	case "deb", "rpm", "apk":
		add("%s package", p.Type)
		if os != "" {
			add("on %s", os)
		}
	case "kernel":
		add("%s", os)
	case "binary":
		add("a program in the image that no package manager installed")
	default:
		add("%s", p.Type)
	}
	if p.Source != "" && p.Source != p.Name {
		add("from source package %s", p.Source)
	}
	if p.Packager != "" {
		// the distribution's name in a package's version proves nothing: nginx.org's
		// own packages look like Debian's
		add("packaged by %s", p.Packager)
	}
	if p.Dev {
		add("a development dependency only")
	}
	if len(p.Paths) > 0 && p.Type != "deb" && p.Type != "rpm" && p.Type != "apk" {
		add("in %s", strings.Join(p.Paths, ", "))
	}
	if p.Note != "" {
		add("%s", p.Note)
	}
	return fmt.Sprintf("%s %s (%s)", p.Name, version, strings.Join(about, ", "))
}
