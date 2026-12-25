package collect

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// madeUp matches the ending that a program gives a name to make it unique: Kubernetes' random
// letters, which leave out the vowels and what looks like them, a hash or the time.
var madeUp = regexp.MustCompile(`-(?:([bcdfghjklmnpqrstvwxz2456789]{5,10})|[0-9a-f]{16,}|[0-9]{8,})$`)

// id is a random UUID, which some programs put in a name, such as Argo Rollouts for a test's job.
var id = regexp.MustCompile(`[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

// wordsLikeIt could be random letters but usually aren't.
var wordsLikeIt = []string{"https", "grpcs", "mssql"}

// plain is a name without its made-up parts, so that the next pod of its kind has the same one.
func plain(name string) string {
	parts := id.Split(name, -1)
	parts = slices.DeleteFunc(parts, func(s string) bool { return strings.Trim(s, "-._") == "" })
	if len(parts) == 0 {
		return name // nothing else to call it
	}
	for i := range parts {
		parts[i] = strings.Trim(parts[i], "-._")
	}
	if id.MatchString(name) {
		name = strings.Join(parts, "-")
	}
	for {
		m := madeUp.FindStringSubmatchIndex(name)
		if m == nil || m[0] == 0 {
			return name
		}
		if m[2] >= 0 {
			// longer ones without a digit are more likely to be somebody's abbreviation
			random := name[m[2]:m[3]]
			if slices.Contains(wordsLikeIt, random) || len(random) > 5 && !strings.ContainsAny(random, "2456789") {
				return name
			}
		}
		name = name[:m[0]]
	}
}

// called is what the pod's containers are listed under: a name that stays the same when the pod is
// replaced. shortLived says that pods like it come and go by themselves, such as a CI job's.
func (p pod) called() (name string, shortLived bool) {
	kind, name := p.owner()
	switch kind {
	case "ReplicaSet", "ReplicationController", "StatefulSet", "DaemonSet":
		return name, false
	case "Node":
		// one that the node starts by itself has the node's name at its end
		return strings.TrimSuffix(p.Name, "-"+name), false
	}
	short := plain(name)
	return short, kind == "Job" || short != name
}

// ShortLived remembers the systems that come and go, so that the time between two CI jobs doesn't
// look as if the software was removed. Otherwise every job would bring its vulnerabilities back as new.
type ShortLived struct {
	For    time.Duration // how long after it was last seen
	Images *Images       // where the package lists are. A system isn't remembered without its own

	seen map[string]remembered
	now  func() time.Time // for tests
}

type remembered struct {
	systems []Inventory // more than one if they ran different images
	last    time.Time
}

// Add puts back the ones that aren't running at the moment.
func (s *ShortLived) Add(c *Cluster) {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	here := map[string][]Inventory{}
	there := map[string]bool{}
	for _, i := range c.Systems {
		there[i.Name] = true
		if i.shortLived && len(i.Gaps) == 0 {
			here[i.Name] = append(here[i.Name], i)
		}
	}
	if s.seen == nil {
		s.seen = map[string]remembered{}
	}
	for name, systems := range here {
		s.seen[name] = remembered{systems: systems, last: now()}
	}
	for name, r := range s.seen {
		switch {
		case now().Sub(r.last) > s.For:
			delete(s.seen, name)
		case !there[name]:
			for _, i := range r.systems {
				if i.Image == "" || s.Images != nil && s.Images.kept(i.Image) {
					c.Systems = append(c.Systems, i)
				}
			}
		}
	}
	slices.SortStableFunc(c.Systems, func(a, b Inventory) int { return strings.Compare(a.Name+"\n"+a.Image, b.Name+"\n"+b.Image) })
}

// kept reports whether an image's list is still in its file.
func (i *Images) kept(key string) bool {
	_, err := os.Stat(i.path(key))
	return err == nil
}
