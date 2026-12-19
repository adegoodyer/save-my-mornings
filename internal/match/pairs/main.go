// Command pairs asks Claude for the names of known packages, then checks that each matches
// what real CVE records call it. It uses the Claude login of whoever runs it.
package main

import (
	"context"
	"fmt"
	"os"

	"go.yaml.in/yaml/v4"

	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

type pair struct {
	Package                    struct{ Type, Name, Source string }
	Vendor, Product, In, Title string
}

func main() {
	missed, err := run(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "pairs:", err)
		os.Exit(2)
	}
	if missed > 0 {
		os.Exit(1)
	}
}

func run(file string) (missed int, err error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	var pairs []pair
	if err := yaml.Unmarshal(b, &pairs); err != nil {
		return 0, err
	}
	var systems []collect.Inventory
	for _, p := range pairs {
		systems = append(systems, collect.Inventory{Packages: []collect.Package{{Type: p.Package.Type, Name: p.Package.Name, Source: p.Package.Source}}})
	}
	book := match.Book{}
	if err := book.Learn(context.Background(), claude.Code{}, book.Unknown(systems), 40, 1); err != nil {
		return 0, err
	}
	for i, p := range pairs {
		var r cve.Record
		r.Containers.CNA = cve.Container{Title: p.Title, Affected: []cve.Affected{{Vendor: p.Vendor, Product: p.Product, PackageName: p.In}}}
		if len(match.NewIndex(systems[i:i+1], book).Match(r)) == 0 {
			missed++
			fmt.Printf("missed: %s %s is %s %s, but goes by %+v\n", p.Package.Type, p.Package.Name, p.Vendor, p.Product, book[match.Key(systems[i].Packages[0])])
		}
	}
	fmt.Printf("%d of %d match\n", len(pairs)-missed, len(pairs))
	return missed, nil
}
