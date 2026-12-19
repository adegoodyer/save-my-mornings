// Package cve reads records in the CVE list's format.
package cve

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type container struct {
	Title        string
	Descriptions []struct{ Lang, Value string }
	Affected     []struct {
		Vendor, Product, PackageName string
		ProgramFiles                 []string
		Versions                     []struct{ Version, Status, LessThan, LessThanOrEqual, VersionType string }
	}
	Metrics []map[string]json.RawMessage
}

// Summary gives the parts of a record that bear on a verdict, as text.
//
// It leaves out defaultStatus, the publisher's answer for versions the record doesn't list.
// PHP2Shell's says "unaffected", though PHP 7.3 wasn't.
func Summary(record []byte) (string, error) {
	var r struct {
		CVEMetadata struct{ CVEID, State string }
		Containers  struct {
			CNA container
			ADP []container
		}
	}
	if err := json.Unmarshal(record, &r); err != nil {
		return "", err
	}
	if r.CVEMetadata.State != "PUBLISHED" {
		return "", fmt.Errorf("the record is %s, not published", strings.ToLower(r.CVEMetadata.State))
	}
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
	for _, c := range append([]container{r.Containers.CNA}, r.Containers.ADP...) {
		for _, m := range c.Metrics {
			for kind, raw := range m {
				metric(line, kind, raw)
			}
		}
	}
	if b.Len() == 0 {
		return "", errors.New("the record is empty")
	}
	return strings.TrimSpace(b.String()), nil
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
