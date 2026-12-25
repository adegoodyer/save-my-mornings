package collect

import (
	"cmp"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// madeUp matches the ending that a program gives a name to make it unique: Kubernetes' random
// letters, which leave out the vowels and what looks like them, a hash or the time.
var madeUp = regexp.MustCompile(`-(?:([bcdfghjklmnpqrstvwxz2456789]{5,10})|[0-9a-f]{16,}|[0-9]{8,})$`)

// joined matches a hash with Kubernetes' random letters straight after it. Programs that make a job
// for each run name it like that, such as Renovate's operator. Only a job's name is taken apart this
// way, as it could be somebody's own.
var joined = regexp.MustCompile(`-[0-9a-f]{3,}[bcdfghjklmnpqrstvwxz2456789]{5}$`)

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
	if kind == "Job" {
		name = joined.ReplaceAllString(name, "")
	}
	short := plain(name)
	return short, kind == "Job" || short != name
}

// ShortLived remembers the systems that come and go, so that the time between two CI jobs doesn't
// look as if the software was removed. Otherwise every job would bring its vulnerabilities back as new.
type ShortLived struct {
	For    time.Duration // how long after it was last seen
	Images *Images       // where the package lists are. A system isn't remembered without its own

	seen map[string]remembered // by name and image, as one kind of job can run many
	now  func() time.Time      // for tests
}

type remembered struct {
	system Inventory
	last   time.Time
}

// Add puts back the ones that aren't running at the moment.
func (s *ShortLived) Add(c *Cluster) {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	if s.seen == nil {
		s.seen = map[string]remembered{}
	}
	there := map[string]bool{}
	for _, i := range c.Systems {
		key := i.Name + "\n" + i.runs.Name // not the digest: a tag that moved replaces the image it was
		there[key] = true
		if i.shortLived && len(i.Gaps) == 0 {
			s.seen[key] = remembered{system: i, last: now()}
		}
	}
	for key, r := range s.seen {
		switch i := r.system; {
		case now().Sub(r.last) > s.For:
			delete(s.seen, key)
		case !there[key] && (i.Image == "" || s.Images != nil && s.Images.kept(i.Image)):
			c.Systems = append(c.Systems, i)
		}
	}
	slices.SortStableFunc(c.Systems, func(a, b Inventory) int {
		return strings.Compare(a.Name+"\n"+a.runs.Name+"\n"+a.Image, b.Name+"\n"+b.runs.Name+"\n"+b.Image)
	})
}

// TellApart gives systems with the same name different ones, as each has a verdict of its own. That
// happens when two versions of something run side by side. The newest keeps the plain name, so that
// an upgrade isn't a new system. It comes last, once every system is there.
func (c *Cluster) TellApart() {
	same := map[string][]int{}
	for i, s := range c.Systems {
		if s.runs.Name != "" {
			same[s.Name] = append(same[s.Name], i)
		}
	}
	for _, at := range same {
		slices.SortStableFunc(at, func(a, b int) int {
			x, y := c.Systems[a].runs, c.Systems[b].runs
			return cmp.Or(byNumber(y.Name, x.Name), strings.Compare(y.Digest, x.Digest))
		})
		taken := map[string]bool{}
		for n, i := range at {
			s := &c.Systems[i]
			tag, _, _ := strings.Cut(s.runs.Name[strings.LastIndex(s.runs.Name, "/")+1:], "@")
			if _, digest, ok := strings.Cut(s.runs.Digest, ":"); ok && taken[tag] {
				tag += ", " + digest[:min(12, len(digest))] // the same tag was moved to another image
			}
			taken[tag] = true
			if n > 0 {
				s.Name += " (" + tag + ")"
			}
		}
	}
}

var pieces = regexp.MustCompile(`[0-9]+|[^0-9]+`)

// byNumber compares names with the numbers in them as numbers, so that 1.10 comes after 1.9.
func byNumber(a, b string) int {
	return slices.CompareFunc(pieces.FindAllString(a, -1), pieces.FindAllString(b, -1), func(x, y string) int {
		if x[0] >= '0' && x[0] <= '9' && y[0] >= '0' && y[0] <= '9' {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y))
		}
		return strings.Compare(x, y)
	})
}

// kept reports whether an image's list is still in its file.
func (i *Images) kept(key string) bool {
	_, err := os.Stat(i.path(key))
	return err == nil
}
