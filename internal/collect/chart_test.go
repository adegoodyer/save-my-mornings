package collect

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	chartRule = regexp.MustCompile(`(?m)^  - apiGroups: \[(.*)\]\n    resources: \[(.*)\]\n(?:    resourceNames: .*list (.*)\) \.Values.*\n)?    verbs: \[(.*)\]`)
	quoted    = regexp.MustCompile(`"([^"]+)"`)
)

// The Helm chart gives a collector what the code asks for and nothing else. A kind that's only in the code would
// silently be a gap on every cluster.
func TestTheChartAllowsWhatACollectorReads(t *testing.T) {
	b, err := os.ReadFile("../../charts/smm-collector/templates/rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var allowed, maps []string
	for _, m := range chartRule.FindAllStringSubmatch(string(b), -1) {
		for _, group := range strings.Split(strings.Trim(m[1], `"`), ", ") {
			for _, kind := range strings.Split(m[2], ", ") {
				if kind == "configmaps" {
					for _, q := range quoted.FindAllStringSubmatch(m[3], -1) {
						maps = append(maps, q[1])
					}
				}
				allowed = append(allowed, strings.TrimSuffix(kind+"."+group, ".")+" "+m[4])
			}
		}
	}
	want := []string{"configmaps get", "tokenreviews.authentication.k8s.io create", reportsKind + " list, get"}
	for _, k := range slices.Concat(strings.Split(coreKinds, ","), routeKinds, []string{middlewareKind}) {
		want = append(want, k+" list")
	}
	// it shares a rule with the current name of Traefik's group and isn't asked for
	allowed = slices.DeleteFunc(allowed, func(s string) bool { return s == "middlewares.traefik.containo.us list" })
	slices.Sort(allowed)
	slices.Sort(want)
	if !slices.Equal(allowed, want) {
		t.Errorf("the chart allows\n %s\nand the code asks for\n %s", strings.Join(allowed, "\n "), strings.Join(want, "\n "))
	}
	named := []string{"coredns"}
	for _, p := range programs {
		for _, s := range p.maps {
			named = append(named, s.name)
		}
	}
	slices.Sort(maps)
	slices.Sort(named)
	if !slices.Equal(maps, named) {
		t.Errorf("the chart allows the ConfigMaps %q and the code asks for %q", maps, named)
	}
}
