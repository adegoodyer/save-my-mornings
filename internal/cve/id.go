package cve

import (
	"regexp"
	"strings"
)

var (
	number   = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	advisory = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
)

// IsNumber reports whether an ID is a CVE number.
func IsNumber(id string) bool { return number.MatchString(id) }

// IsAdvisory reports whether an ID is a GitHub advisory's. Half of what projects publish there
// never gets a CVE number.
func IsAdvisory(id string) bool { return advisory.MatchString(id) }

// Tidy gives an ID as it's written: cve-2031-1 is CVE-2031-1 and ghsa-JFH8-... is GHSA-jfh8-...
func Tidy(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 4 && strings.EqualFold(id[:4], "ghsa") {
		return "GHSA" + strings.ToLower(id[4:])
	}
	return strings.ToUpper(id)
}

// Repo is the GitHub project that published an advisory, such as argoproj/argo-cd. It's empty
// for anything else.
func (r Record) Repo() string {
	if !IsAdvisory(r.CVEMetadata.CVEID) {
		return ""
	}
	for _, l := range r.Containers.CNA.References {
		if m := ownAdvisory.FindStringSubmatch(l.URL); m != nil {
			return m[1]
		}
	}
	return ""
}

var ownAdvisory = regexp.MustCompile(`^https://github\.com/([^/]+/[^/]+)/security/advisories/GHSA-[^/]+$`)
