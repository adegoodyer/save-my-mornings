package match

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// Kernel sorts the Linux kernel's CVEs for one machine. There can be a thousand in a day, so
// the question is how far behind the kernel is, not what each one does.
type Kernel struct {
	Version string
	Open    []string // not fixed in this version, in code that's used or could be
	Fixed   int      // fixed, or the fault came in a later version
	Unused  int      // in drivers for hardware this machine doesn't have
	Newest  string   // the lowest version of its own series that has every fix known for it
	NoFix   int      // open, with no fix in its series
}

// IsKernel reports whether a record is about the Linux kernel.
func IsKernel(r cve.Record) bool { return r.CVEMetadata.AssignerShortName == "Linux" }

var windows = regexp.MustCompile(`(?i)^(microsoft )?windows\b`)

// IsWindows reports whether a record is about nothing but Windows itself, which no collector reads.
func IsWindows(r cve.Record) bool {
	a := r.Containers.CNA.Affected
	return len(a) > 0 && !slices.ContainsFunc(a, func(a cve.Affected) bool {
		return !strings.HasPrefix(strings.ToLower(a.Vendor), "microsoft") || !windows.MatchString(a.Product)
	})
}

// Add sorts one record.
func (k *Kernel) Add(r cve.Record, on collect.Kernel) {
	k.Version = on.Version
	fixed, fix := kernelFixed(on.Version, r.Containers.CNA.Affected)
	switch {
	case fixed:
		k.Fixed++
	case !kernelUses(on, r.Containers.CNA.Affected):
		k.Unused++
	default:
		k.Open = append(k.Open, r.CVEMetadata.CVEID)
		if fix == "" {
			k.NoFix++
		} else if n, _ := numbers(fix); k.Newest == "" || func() bool { was, _ := numbers(k.Newest); return compare(n, was) > 0 }() {
			k.Newest = fix
		}
	}
}

// kernelUses reports whether any file a record names is in code that's used or could be.
// Without knowing, it says yes.
func kernelUses(on collect.Kernel, affected []cve.Affected) bool {
	if len(on.Modules) == 0 {
		return true
	}
	files := 0
	for _, a := range affected {
		for _, f := range a.ProgramFiles {
			files++
			if arch, _, ok := strings.Cut(strings.TrimPrefix(f, "arch/"), "/"); ok && strings.HasPrefix(f, "arch/") && arch != "x86" && strings.Contains(on.Version, "x86") {
				continue
			}
			if u := use(on, f); u != collect.NoHardware && u != collect.Refused {
				return true
			}
		}
	}
	return files == 0
}

// use says how the code in a file is used. A driver's files can be in folders below its
// module's. Code with no module near it, such as mm/, is always there.
func use(on collect.Kernel, file string) collect.Use {
	for dir := path.Dir(file); strings.Count(dir, "/") >= 1; dir = path.Dir(dir) {
		if u, ok := on.Modules[dir]; ok {
			return u
		}
	}
	return collect.InUse
}

// backports are kernels whose builders add fixes (and faults) without changing the upstream
// version. What upstream says about a version isn't true of them.
var backports = regexp.MustCompile(`\.(el|amzn|fc)\d|-default$|-generic$|-(aws|azure|gcp|oracle|lowlatency)$`)

// kernelFixed reports whether a kernel has the fix, or never had the fault. If not, it gives
// the version in its own series that does, if there is one.
func kernelFixed(version string, affected []cve.Affected) (fixed bool, fix string) {
	have, ok := numbers(version)
	if !ok || len(have) < 2 {
		return false, ""
	}
	for _, a := range affected {
		for _, v := range a.Versions {
			if v.Status != "unaffected" {
				continue
			}
			from, ok := numbers(v.Version)
			switch {
			case v.Version == "0" && v.LessThan != "":
				// before the fault was added
				if to, ok := numbers(v.LessThan); ok && compare(have, to) < 0 && !backports.MatchString(version) {
					return true, ""
				}
			case !ok && v.VersionType != "original_commit_for_fix":
				continue
			case strings.HasSuffix(v.LessThanOrEqual, ".*") && len(from) >= 2 && from[0] == have[0] && from[1] == have[1]:
				if backports.MatchString(version) {
					return false, ""
				}
				if compare(have, from) >= 0 {
					return true, ""
				}
				fix = v.Version
			case v.LessThanOrEqual == "*":
				// the first mainline release with the fix, such as 7.4-rc6
				m, ok := numbers(strings.SplitN(v.Version, "-", 2)[0])
				if ok && compare(have, m) > 0 && !backports.MatchString(version) {
					return true, ""
				}
			}
		}
	}
	return false, fix
}

// KernelSays is what a kernel's own record says about one kernel.
type KernelSays struct {
	Fixed bool     // it has the fix or never had the fault
	Fix   string   // the version in its own series with the fix, if there is one
	Uses  []string // how each folder with the fault is used
	// Refused is set when all of the fault is in modules that the kernel won't load.
	Refused string
}

// OneKernel reads a kernel record for one kernel.
func OneKernel(r cve.Record, on collect.Kernel) KernelSays {
	var s KernelSays
	s.Fixed, s.Fix = kernelFixed(on.Version, r.Containers.CNA.Affected)
	refused, files := []string{}, 0
	for _, a := range r.Containers.CNA.Affected {
		for _, f := range a.ProgramFiles {
			how := "whether it's used isn't known"
			files++
			if len(on.Modules) > 0 {
				u := use(on, f)
				how = string(u)
				if line := on.Told[path.Dir(f)]; line != "" && u != collect.InUse {
					how += ", though modprobe is told not to load it: " + line
				}
				if u == collect.Refused {
					files--
					if d := path.Dir(f); !slices.Contains(refused, d) {
						refused = append(refused, d)
					}
				}
			}
			if line := path.Dir(f) + ": " + how; !slices.Contains(s.Uses, line) {
				s.Uses = append(s.Uses, line)
			}
		}
	}
	if files == 0 && len(refused) > 0 {
		s.Refused = strings.Join(refused, ", ")
	}
	return s
}
