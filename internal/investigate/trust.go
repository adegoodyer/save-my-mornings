package investigate

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// How far a page is trusted depends on its address alone. What a page or Claude says about
// itself counts for nothing.

// distroPages are written by a distribution. Its bug trackers, mailing lists and forums
// aren't here, as anyone can write in those.
var distroPages = map[string]string{
	"security-tracker.debian.org": "Debian", "ubuntu.com": "Ubuntu", "security.alpinelinux.org": "Alpine",
	"access.redhat.com": "Red Hat", "security.access.redhat.com": "Red Hat", "www.suse.com": "SUSE",
	"errata.rockylinux.org": "Rocky Linux", "errata.almalinux.org": "AlmaLinux", "alas.aws.amazon.com": "Amazon Linux",
}

var governments = []string{
	"cisa.gov", "nist.gov", "cert.org", "ncsc.gov.uk", "cert.europa.eu", "enisa.europa.eu", "cert.ssi.gouv.fr", "bsi.bund.de",
	"cyber.gc.ca", "cyber.gov.au", "jpcert.or.jp", "cert.pl",
}

// researchers are firms that study attacks for a living.
var researchers = []string{
	"akamai.com", "aquasec.com", "assetnote.io", "research.checkpoint.com", "blog.cloudflare.com", "cloud.google.com", "crowdstrike.com",
	"securitylabs.datadoghq.com", "elastic.co", "welivesecurity.com", "labs.f5.com", "fortiguard.com", "greynoise.io", "horizon3.ai",
	"huntress.com", "imperva.com", "jfrog.com", "unit42.paloaltonetworks.com", "projectdiscovery.io", "blog.qualys.com", "rapid7.com",
	"securelist.com", "sentinelone.com", "shadowserver.org", "slcyber.io", "snyk.io", "socket.dev", "sophos.com", "sysdig.com",
	"blog.talosintelligence.com", "tenable.com", "trendmicro.com", "volexity.com", "vulncheck.com", "watchtowr.com", "labs.watchtowr.com",
	"wiz.io", "zerodayinitiative.com",
}

// anyone marks the parts of a site where visitors write.
var anyone = regexp.MustCompile(`(?i)(^|[/.-])(forums?|discourse|community|discussions?|comments?|issues?|questions?|answers?|bugs?|bugzilla|lists?|wiki|users?|pulls?|merge_requests|t)([/.]|$)`)

// vendorPages are the addresses that the CVE record's publisher gives as the vendor's.
type vendorPages []string

func (v vendorPages) has(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	if host == "github.com" || host == "gitlab.com" {
		// a commit on GitHub can come from anyone's copy of the repo, so only these are sure
		// to be written by its owners
		p := strings.Split(strings.Trim(u.Path, "/"), "/")
		owners := len(p) >= 4 && (p[2] == "releases" || p[2] == "security" && p[3] == "advisories")
		return owners && v.contains(host+"/"+strings.ToLower(p[0]+"/"+p[1]))
	}
	return v.contains(host)
}

func (v vendorPages) contains(s string) bool {
	for _, p := range v {
		if p == s {
			return true
		}
	}
	return false
}

// shared are sites where every user has pages, so the site's name says nothing.
var shared = []string{
	"github.com", "gitlab.com", "github.io", "githubusercontent.com", "medium.com", "substack.com", "blogspot.com", "wordpress.com",
	"google.com", "x.com", "twitter.com", "reddit.com", "youtube.com", "huntr.com", "huntr.dev", "hackerone.com", "vuldb.com", "openwall.com",
	"seclists.org", "pastebin.com", "notion.site", "packetstormsecurity.com", "exploit-db.com",
}

func vendorsFrom(references []string) vendorPages {
	var out vendorPages
	for _, r := range references {
		u, err := url.Parse(r)
		if err != nil || u.Scheme != "https" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "github.com" || host == "gitlab.com" {
			if p := strings.Split(strings.Trim(u.Path, "/"), "/"); len(p) >= 2 {
				out = append(out, host+"/"+strings.ToLower(p[0]+"/"+strings.TrimSuffix(p[1], ".git")))
			}
			continue
		}
		if !under(host, shared) && !anyone.MatchString(host) {
			out = append(out, host)
		}
	}
	return out
}

// sourceOf says who publishes a page and how far to trust it.
func (v vendorPages) sourceOf(address string) (name string, trust assess.Trust) {
	u, err := url.Parse(address)
	if err != nil {
		return address, assess.Unofficial
	}
	host := strings.ToLower(u.Hostname())
	name = strings.TrimPrefix(host, "www.")
	switch {
	case v.has(u) && (host == "github.com" || host == "gitlab.com"):
		return name, assess.Vendor
	case anyone.MatchString(host + u.Path):
		return name, assess.Unofficial
	case distroPages[host] != "":
		return distroPages[host], assess.Distribution
	case v.has(u):
		return name, assess.Vendor
	case under(host, governments):
		return name, assess.Government
	case under(host, researchers):
		return name, assess.Research
	}
	return name, assess.Unofficial
}

func under(host string, sites []string) bool {
	for _, s := range sites {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// originOf is who a page counts as. A site where every user has pages counts by user, but
// repos that claim an exploit are all one: see repos.
func originOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	if host == "github.com" || host == "gist.github.com" || host == "raw.githubusercontent.com" || host == "gitlab.com" {
		return repos
	}
	for _, s := range []string{"medium.com", "x.com", "twitter.com", "reddit.com"} {
		if host == s {
			return host + "/" + strings.Split(strings.Trim(u.Path, "/")+"/", "/")[0]
		}
	}
	for _, list := range [][]string{governments, researchers} {
		for _, s := range list {
			if under(host, []string{s}) {
				return s
			}
		}
	}
	return host
}
