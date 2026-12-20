package collect

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// maxRelated keeps the list short. Half of a system can have "perl" in its name.
const maxRelated = 60

var familyEnd = regexp.MustCompile(`[-_+]|\d*\.\d|\d+$`)

// family is the part of a name that its relatives share: "krb" for krb5-libs, "gstreamer"
// for libgstreamer1.0-0.
func family(name string) string {
	name = strings.ToLower(name)
	short := strings.TrimPrefix(name, "lib")
	if at := familyEnd.FindStringIndex(short); at != nil {
		short = short[:at[0]]
	}
	if len(short) < 3 {
		return name
	}
	return short
}

func distroPackage(p Package) bool { return p.Type == "deb" || p.Type == "rpm" || p.Type == "apk" }

// related says what else is installed of the software that a package belongs to. A
// distribution splits one source into many packages and lists them all when one has a fault,
// so a client library looks as vulnerable as the server it talks to.
//
// Only a system with a full list of packages gets one: a Dockerfile's isn't.
func (i Inventory) related(matched []Package) []assess.Fact {
	if i.OS == "" {
		return nil
	}
	var facts []assess.Fact
	done := map[string]bool{}
	for _, m := range matched {
		source := m.Source
		if source == "" {
			source = m.Name
		}
		if !distroPackage(m) || done[source] {
			continue
		}
		done[source] = true
		word, total := family(source), 0
		var same, alike []string
		for _, p := range i.Packages {
			if p.Type == "container image" || p.Type == "kernel" {
				continue
			}
			total++
			name := strings.TrimSpace(p.Name + " " + p.Version)
			if !distroPackage(p) {
				name += " (" + p.Type + ")"
			}
			switch {
			case p.Source == source || p.Name == source && p.Source == "":
				same = append(same, name)
			case strings.Contains(strings.ToLower(p.Name+" "+p.Source), word):
				alike = append(alike, name)
			}
		}
		which := fmt.Sprintf("from the source package %s", source)
		if len(same)+len(alike) <= maxRelated {
			which += fmt.Sprintf(" or have %q in their name", word)
			same = append(same, alike...)
		}
		slices.Sort(same)
		unseen := "Programs installed without a package manager may be missing from the list"
		if slices.ContainsFunc(i.Packages, func(p Package) bool { return p.Type == "snap" }) {
			unseen = "Snaps are included. " + unseen
		} else if i.SawSnaps {
			unseen = "There are no snaps. " + unseen
		}
		facts = append(facts, assess.Fact{Kind: assess.RelatedPackages, Text: fmt.Sprintf(
			"Of the %d packages on this system, only these come %s: %s. %s",
			total, which, strings.Join(slices.Compact(same), ", "), unseen)})
	}
	return facts
}
