package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Repo reads the lockfiles and Dockerfiles in a folder. If it's a git repository, files git
// ignores are left out: a build left lying around isn't what the repo ships.
func (s Syft) Repo(ctx context.Context, dir string) (Inventory, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return Inventory{}, err
	}
	if !info.IsDir() {
		return Inventory{}, fmt.Errorf("%s isn't a folder", dir)
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return Inventory{}, err
	}
	r, err := s.scan(ctx, "dir:"+dir, "--exclude", "./**/node_modules/**", "--exclude", "./.git/**")
	if err != nil {
		return Inventory{}, err
	}
	inv := Inventory{Name: dir, Collected: time.Now(), Packages: r.packages()}
	files, err := repoFiles(ctx, dir)
	if err != nil {
		return Inventory{}, err
	}
	inv.Packages = slices.DeleteFunc(inv.Packages, func(p Package) bool {
		return len(p.Paths) > 0 && !slices.ContainsFunc(p.Paths, func(f string) bool { return files[f] })
	})
	inv.Context = []assess.Fact{{Kind: "repo", Text: "these are the repository's files, not a running system. What's deployed may differ"}}
	if err := inv.markDev(dir, files); err != nil {
		return Inventory{}, err
	}
	if err := inv.addComposerDev(dir, files); err != nil {
		return Inventory{}, err
	}
	inv.findGaps(files)
	return inv, inv.readDockerfiles(dir, files)
}

// addComposerDev adds the development packages in composer.lock files, which Syft leaves out.
func (i *Inventory) addComposerDev(dir string, files map[string]bool) error {
	for _, f := range sorted(files, func(base string) bool { return base == "composer.lock" }) {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var lock struct {
			Dev []struct{ Name, Version string } `json:"packages-dev"`
		}
		if err := json.Unmarshal(b, &lock); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		for _, p := range lock.Dev {
			i.Packages = append(i.Packages, Package{Name: p.Name, Version: p.Version, Type: "php-composer", Paths: []string{f}, Dev: true})
		}
	}
	return nil
}

// locks are the files that pin the versions a manifest asks for. Without one, nobody knows
// what gets installed.
var locks = map[string][]string{
	"package.json":  {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"},
	"composer.json": {"composer.lock"},
	"pipfile":       {"Pipfile.lock"},
	"gemfile":       {"Gemfile.lock"},
	"cargo.toml":    {"Cargo.lock"},
}

func (i *Inventory) findGaps(files map[string]bool) {
	for _, f := range sorted(files, func(base string) bool { return locks[base] != nil }) {
		locked := false
		for dir := path.Dir(f); ; dir = path.Dir(dir) { // a workspace's lockfile is further up
			locked = locked || slices.ContainsFunc(locks[strings.ToLower(path.Base(f))], func(l string) bool { return files[path.Join(dir, l)] })
			if dir == "." {
				break
			}
		}
		if !locked {
			i.Gaps = append(i.Gaps, f+" has no lockfile, so the versions it installs aren't known")
		}
	}
}

// sorted gives the repo's files whose name, in lower case, is wanted.
func sorted(files map[string]bool, want func(base string) bool) []string {
	var out []string
	for f, ours := range files {
		if ours && want(strings.ToLower(path.Base(f))) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// repoFiles lists the files that belong to the repo, with / between folders.
func repoFiles(ctx context.Context, dir string) (map[string]bool, error) {
	files := map[string]bool{}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if out, err := cmd.Output(); err == nil {
		for f := range strings.SplitSeq(string(out), "\x00") {
			files[f] = f != ""
		}
		return files, nil
	}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = true
		return err
	})
	return files, err
}

// markDev marks npm packages that a package.json beside the lockfile has only for development.
func (i *Inventory) markDev(dir string, files map[string]bool) error {
	type deps struct{ Dependencies, DevDependencies, OptionalDependencies map[string]string }
	found := map[string]deps{}
	for f, ours := range files {
		if !ours || path.Base(f) != "package.json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if errors.Is(err, fs.ErrNotExist) {
			continue // deleted, not committed yet
		}
		if err != nil {
			return err
		}
		var d deps
		if json.Unmarshal(b, &d) == nil {
			found[path.Dir(f)] = d
		}
	}
	for n := range i.Packages {
		p := &i.Packages[n]
		if p.Type != "npm" || len(p.Paths) == 0 {
			continue
		}
		p.Dev = !slices.ContainsFunc(p.Paths, func(f string) bool {
			d, ok := found[path.Dir(f)]
			_, dev := d.DevDependencies[p.Name]
			_, used := d.Dependencies[p.Name]
			_, optional := d.OptionalDependencies[p.Name]
			return !ok || !dev || used || optional
		})
	}
	return nil
}

var (
	install  = regexp.MustCompile(`\b(apt-get|apt|apk|dnf|microdnf|yum)\s+(?:-\S+\s+)*(?:install|add)\s+([^&|;]+)`)
	packager = map[string]string{"apt-get": "deb", "apt": "deb", "apk": "apk", "dnf": "rpm", "microdnf": "rpm", "yum": "rpm"}
	pkgName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)
)

// readDockerfiles adds the base images and the packages that Dockerfiles install. Syft can't:
// nothing is installed yet.
func (i *Inventory) readDockerfiles(dir string, files map[string]bool) error {
	for _, f := range sorted(files, func(base string) bool {
		return base == "dockerfile" || base == "containerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
	}) {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		lines := dockerLines(b)
		i.builtOn(f, lines)
		for _, line := range lines {
			word, rest, _ := strings.Cut(line, " ")
			switch strings.ToUpper(word) {
			case "FROM", "CMD", "ENTRYPOINT":
				i.Context = append(i.Context, assess.Fact{Kind: "dockerfile", Text: redact(f + ": " + line)})
			case "RUN":
				i.installed(f, rest)
			}
		}
	}
	return nil
}

// builtOn adds the images that a Dockerfile starts from. What's inside them isn't in the repo,
// so that's a gap.
func (i *Inventory) builtOn(file string, lines []string) {
	stages := map[string]bool{}
	var unknown []string
	for _, line := range lines {
		words := slices.DeleteFunc(strings.Fields(line), func(w string) bool { return strings.HasPrefix(w, "--") })
		if len(words) < 2 || !strings.EqualFold(words[0], "FROM") {
			continue
		}
		ref := words[1]
		earlier := stages[strings.ToLower(ref)]
		if len(words) == 4 && strings.EqualFold(words[2], "AS") {
			stages[strings.ToLower(words[3])] = true
		}
		if earlier || strings.EqualFold(ref, "scratch") {
			continue
		}
		if !slices.Contains(unknown, ref) {
			unknown = append(unknown, ref)
		}
		p := itself(ref)
		if strings.Contains(p.Name, "$") {
			continue // its name is only known when it's built
		}
		if strings.Contains(p.Version, "$") {
			p.Version = ""
		}
		p.Note = "which " + file + " builds on. Its name doesn't say exactly which version is in it"
		if !slices.ContainsFunc(i.Packages, func(q Package) bool { return q.Type == p.Type && q.Name == p.Name && q.Version == p.Version }) {
			i.Packages = append(i.Packages, p)
		}
	}
	if len(unknown) > 0 {
		i.Gaps = append(i.Gaps, redact(fmt.Sprintf("%s builds on %s and a repository doesn't show what's in that. To find out, check the image that it builds", file, strings.Join(unknown, " and "))))
	}
}

func (i *Inventory) installed(file, command string) {
	for _, m := range install.FindAllStringSubmatch(command, -1) {
		skip := false
		for _, w := range strings.Fields(m[2]) {
			if skip || strings.HasPrefix(w, "-") {
				// apk's --virtual and -t name a group, not a package
				skip = w == "--virtual" || w == "-t"
				continue
			}
			n, version, _ := strings.Cut(strings.Trim(w, `"'`), "=")
			if !pkgName.MatchString(n) {
				continue // a variable, or a version range
			}
			p := Package{Name: n, Version: version, Type: packager[m[1]], Note: "installed by " + file}
			if version == "" {
				p.Note += ", which doesn't say which version"
			}
			if !slices.ContainsFunc(i.Packages, func(q Package) bool { return q.Name == p.Name && q.Note == p.Note }) {
				i.Packages = append(i.Packages, p)
			}
		}
	}
}

// dockerLines gives a Dockerfile's instructions, each on one line, with no comments.
func dockerLines(b []byte) []string {
	var lines []string
	var line string
	for l := range strings.Lines(string(b)) {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		more := strings.HasSuffix(t, `\`)
		line = strings.TrimSpace(line + " " + strings.TrimSuffix(t, `\`))
		if !more {
			lines = append(lines, strings.Join(strings.Fields(line), " "))
			line = ""
		}
	}
	if line != "" {
		lines = append(lines, strings.Join(strings.Fields(line), " "))
	}
	return lines
}
