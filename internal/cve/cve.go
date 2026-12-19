// Package cve reads records in the CVE list's format.
package cve

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Record is a CVE record.
type Record struct {
	CVEMetadata struct {
		CVEID, State, AssignerShortName, DatePublished, DateUpdated string
	}
	Containers struct {
		CNA Container
		ADP []Container
	}
}

// Container is what one publisher says about a vulnerability.
type Container struct {
	Title        string
	Descriptions []struct{ Lang, Value string }
	Affected     []Affected
	Metrics      []map[string]json.RawMessage
	References   []Reference
}

// Reference is a link, with what the publisher says it is, such as "vendor-advisory".
type Reference struct {
	URL  string
	Tags []string
}

// Affected is one product, with its versions.
type Affected struct {
	Vendor, Product, PackageName string
	CollectionURL                string // the registry it's in, such as https://pypi.org
	ProgramFiles                 []string
	Versions                     []Version
}

// Version is one version, or a range from it.
type Version struct{ Version, Status, LessThan, LessThanOrEqual, VersionType string }

// Parse reads a published record.
func Parse(record []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(record, &r); err != nil {
		return r, err
	}
	if r.CVEMetadata.State != "PUBLISHED" {
		return r, fmt.Errorf("the record is %s, not published", strings.ToLower(r.CVEMetadata.State))
	}
	return r, nil
}

// Published is when it came out. Some records leave out the time zone. One that can't be read
// counts as new, so that it isn't missed.
func (r Record) Published() time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", time.DateOnly} {
		if t, err := time.Parse(layout, r.CVEMetadata.DatePublished); err == nil {
			return t
		}
	}
	return time.Now()
}

// Description is the publisher's, in English.
func (r Record) Description() string {
	for _, d := range r.Containers.CNA.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

// Summary reads a record and gives the parts that bear on a verdict, as text.
//
// It leaves out defaultStatus, the publisher's answer for versions the record doesn't list.
// PHP2Shell's says "unaffected", though PHP 7.3 wasn't.
func Summary(record []byte) (string, error) {
	r, err := Parse(record)
	if err != nil {
		return "", err
	}
	return r.Summary(), nil
}

// Summary gives the parts of a record that bear on a verdict, as text.
func (r Record) Summary() string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("%s", r.CVEMetadata.CVEID)
	if r.Containers.CNA.Title != "" {
		line("Title: %s", r.Containers.CNA.Title)
	}
	for _, d := range r.Containers.CNA.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			line("%s", strings.TrimSpace(d.Value))
		}
	}
	for _, a := range r.Containers.CNA.Affected {
		name := strings.TrimSpace(a.Vendor + " " + a.Product + " " + a.PackageName)
		if len(a.ProgramFiles) > 0 {
			name += " (" + strings.Join(a.ProgramFiles, ", ") + ")"
		}
		for _, v := range a.Versions {
			if v.VersionType == "git" {
				continue // commit hashes: no system reports those
			}
			s := v.Version
			switch {
			case v.LessThan != "":
				s += " up to, not including " + v.LessThan
			case v.LessThanOrEqual != "":
				s += " up to " + v.LessThanOrEqual
			}
			line("%s: %s %s", name, s, v.Status)
		}
	}
	for _, c := range append([]Container{r.Containers.CNA}, r.Containers.ADP...) {
		for _, m := range c.Metrics {
			for kind, raw := range m {
				metric(line, kind, raw)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func metric(line func(string, ...any), kind string, raw json.RawMessage) {
	if strings.HasPrefix(kind, "cvss") {
		var s struct {
			BaseScore    float64
			VectorString string
		}
		if json.Unmarshal(raw, &s) == nil && s.BaseScore > 0 {
			line("Score: %.1f (%s)", s.BaseScore, s.VectorString)
		}
		return
	}
	var o struct {
		Type    string
		Content struct {
			DateAdded string
			Options   []map[string]string
		}
	}
	if kind != "other" || json.Unmarshal(raw, &o) != nil {
		return
	}
	if o.Type == "kev" {
		line("On CISA's list of exploited vulnerabilities since %s", o.Content.DateAdded)
	}
	for _, opt := range o.Content.Options {
		if e := opt["Exploitation"]; e != "" {
			line("Exploitation, according to CISA: %s", e)
		}
	}
}
