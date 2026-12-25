package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/registry"
)

// Image is what's in a container image.
type Image struct {
	OS       string
	Packages []Package
}

// RunningImage is an image that a container runs, on a machine of one architecture.
type RunningImage struct {
	Name   string // as the container asks for it, such as nginx:1.29
	Digest string // what the tag stood for when it was pulled, as digestOf gives it. Empty if that isn't known
	Arch   string // such as amd64. Empty if it isn't known
}

// Key is the same for every container that runs the same image. It doesn't name the image.
func (i RunningImage) Key() string {
	h := sha256.Sum256([]byte(cmp.Or(i.Digest, i.Name) + "|" + i.Arch))
	return hex.EncodeToString(h[:])
}

// Source is what to ask the registry for: what's running, even if the tag has moved since.
func (i RunningImage) Source() string {
	name, _, _ := strings.Cut(i.Name, "@")
	if !strings.HasPrefix(i.Digest, "sha256:") {
		return i.Name
	}
	if n := strings.LastIndex(name, ":"); n > strings.LastIndex(name, "/") {
		name = name[:n]
	}
	return name + "@" + i.Digest
}

// Platform is how a registry names the architecture. Empty if it isn't known
func (i RunningImage) Platform() string {
	if i.Arch == "" {
		return ""
	}
	return "linux/" + i.Arch
}

// ErrScannerDown is what Images.Scan gives when nothing answers, as when it's still starting. It
// says nothing about the image, so the image keeps its place.
var ErrScannerDown = errors.New("the scanner can't be reached")

// Images keeps what's in each image that runs in a cluster. An image never changes, so each one is
// only read once. The lists are kept in files, as together they'd need more memory than a collector has.
type Images struct {
	Dir string // where the lists are kept
	// Scan reads an image from its registry. Without it, only Trivy Operator's lists are used
	Scan func(ctx context.Context, source, platform string) (Image, error)
	Say  func(format string, a ...any)

	mu      sync.Mutex
	known   map[string]about
	failed  map[string]failure
	waiting []RunningImage
	refused map[string]bool // Trivy Operator's lists that turned out to be about another image

	retry time.Duration // how long after a failure it's tried again: an hour when 0
	pause time.Duration // between tries while the scanner is down: 5 seconds when 0
}

// about is what stays in memory about an image: enough for the facts about a container.
type about struct {
	os      string
	library []Package // the C library, which some faults depend on
	empty   bool
}

type failure struct {
	why string
	at  time.Time
}

func (i *Images) path(key string) string { return filepath.Join(i.Dir, key+".json") }

// has reports whether an image's packages are known, from this run or one before it.
func (i *Images) has(key string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, ok := i.known[key]; ok {
		return true
	}
	b, err := os.ReadFile(i.path(key))
	if err != nil {
		return false
	}
	var img Image
	if json.Unmarshal(b, &img) != nil {
		return false // cut off when it was written, so it's read again
	}
	i.note(key, img)
	return true
}

func (i *Images) note(key string, img Image) {
	a := about{os: img.OS, empty: len(img.Packages) == 0}
	if p := cLibrary(img.Packages); p != nil {
		a.library = []Package{{Name: p.Name, Version: p.Version}}
	}
	if i.known == nil {
		i.known = map[string]about{}
	}
	i.known[key] = a
	delete(i.failed, key)
}

func (i *Images) save(key string, img Image) error {
	b, err := json.Marshal(img)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(i.Dir, 0o700); err != nil {
		return err
	}
	tmp := i.path(key) + ".part"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, i.path(key)); err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.note(key, img)
	return nil
}

// Raw is an image's list as JSON.
func (i *Images) Raw(key string) ([]byte, error) { return os.ReadFile(i.path(key)) }

// keep makes these the images that are wanted: those that aren't known are to be scanned, and
// lists that nothing has used for a month are deleted.
func (i *Images) keep(running []RunningImage) {
	now := time.Now()
	i.mu.Lock()
	defer i.mu.Unlock()
	used := map[string]bool{}
	i.waiting = nil
	for _, r := range running {
		key := r.Key()
		if used[key] {
			continue
		}
		used[key] = true
		if _, ok := i.known[key]; ok {
			if fi, err := os.Stat(i.path(key)); err != nil {
				delete(i.known, key) // somebody emptied the folder
			} else {
				if now.Sub(fi.ModTime()) > 24*time.Hour {
					_ = os.Chtimes(i.path(key), now, now)
				}
				continue
			}
		}
		if f, ok := i.failed[key]; i.Scan != nil && (!ok || now.Sub(f.at) >= cmp.Or(i.retry, time.Hour)) {
			i.waiting = append(i.waiting, r)
		}
	}
	for key := range i.known {
		if !used[key] {
			delete(i.known, key)
		}
	}
	for key := range i.failed {
		if !used[key] {
			delete(i.failed, key)
		}
	}
	files, _ := os.ReadDir(i.Dir)
	for _, f := range files {
		key, ours := strings.CutSuffix(f.Name(), ".json")
		if fi, err := f.Info(); err == nil && ours && len(key) == 64 && !used[key] && now.Sub(fi.ModTime()) > 30*24*time.Hour {
			_ = os.Remove(filepath.Join(i.Dir, f.Name()))
		}
	}
}

// listed is what's known about one container's image, with why if its packages aren't.
func (i *Images) listed(r RunningImage) listed {
	i.mu.Lock()
	defer i.mu.Unlock()
	key := r.Key()
	none := "there's no package list for image " + r.Name
	if a, ok := i.known[key]; ok {
		if a.empty {
			return listed{os: a.os, gap: none + ", as nothing in it was recognised"}
		}
		return listed{os: a.os, packages: a.library, image: key}
	}
	switch f, ok := i.failed[key]; {
	case ok:
		return listed{gap: none + ", as it couldn't be scanned: " + f.why}
	case i.Scan != nil:
		return listed{gap: none + " yet, as it's waiting to be scanned"}
	}
	return listed{gap: none}
}

func (i *Images) say(format string, a ...any) {
	if i.Say != nil {
		i.Say(format, a...)
	}
}

// ScanWaiting scans the images that are waiting, one at a time. It says how many it dealt with.
// It stops early if the scanner can't be reached.
func (i *Images) ScanWaiting(ctx context.Context) int {
	done := 0
	for ctx.Err() == nil {
		i.mu.Lock()
		if len(i.waiting) == 0 {
			i.mu.Unlock()
			break
		}
		next, left := i.waiting[0], len(i.waiting)
		i.mu.Unlock()

		key := next.Key()
		img, err := i.scan(ctx, next)
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, ErrScannerDown) {
			i.say("%d images still have to be scanned: %v", left, err)
			break
		}
		if err == nil {
			err = i.save(key, img)
		}
		i.mu.Lock()
		if err != nil {
			if i.failed == nil {
				i.failed = map[string]failure{}
			}
			i.failed[key] = failure{why: brief(redact(err.Error())), at: time.Now()}
		}
		i.waiting = slices.DeleteFunc(i.waiting, func(r RunningImage) bool { return r.Key() == key })
		i.mu.Unlock()
		if err != nil {
			i.say("couldn't scan image %s: %v", next.Name, err)
		}
		done++
	}
	return done
}

// scan gives a scanner two minutes to start, as it may have run out of memory and be starting again.
func (i *Images) scan(ctx context.Context, r RunningImage) (Image, error) {
	pause := cmp.Or(i.pause, 5*time.Second)
	for try := 1; ; try++ {
		img, err := i.Scan(ctx, r.Source(), r.Platform())
		if !errors.Is(err, ErrScannerDown) || try == 24 {
			return img, err
		}
		select {
		case <-ctx.Done():
			return Image{}, ctx.Err()
		case <-time.After(pause):
		}
	}
}

var (
	refused      = regexp.MustCompile(`UNAUTHORIZED|DENIED|\b40[13] |no basic auth credentials`)
	imageName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]*$`)
	platformName = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
)

// FromRegistry reads what's in an image straight from its registry, without a container engine. It
// uses the registry logins in Docker's config file, which DOCKER_CONFIG can give the folder of. Login
// can give more.
func (s Syft) FromRegistry(ctx context.Context, source, platform string) (Image, error) {
	if !imageName.MatchString(source) {
		return Image{}, fmt.Errorf("%q isn't an image", source)
	}
	args := []string{"registry:" + source}
	if platform != "" {
		if !platformName.MatchString(platform) {
			return Image{}, fmt.Errorf("%q isn't a platform, such as linux/amd64", platform)
		}
		args = append(args, "--platform", platform)
	}
	var login *registry.Login
	var noLogin error
	if s.Login != nil {
		login, noLogin = s.Login(ctx, registry.Host(source))
	}
	with := s
	if login != nil {
		// in the environment, because anybody on the machine can read a command's options
		with.env = []string{"SYFT_REGISTRY_AUTH_AUTHORITY=" + registry.Host(source),
			"SYFT_REGISTRY_AUTH_USERNAME=" + login.User, "SYFT_REGISTRY_AUTH_PASSWORD=" + login.Password}
	}
	r, err := with.scan(ctx, args...)
	if err != nil && login != nil && refused.MatchString(err.Error()) {
		// a public image can be read by anybody, even if this identity may not pull there
		if r, err = s.scan(ctx, args...); err != nil && refused.MatchString(err.Error()) {
			return Image{}, errors.New("the registry refused the login that the pod's identity gave. It may need permission to pull images")
		}
	}
	if err != nil && noLogin != nil && refused.MatchString(err.Error()) {
		return Image{}, fmt.Errorf("the registry needs a login, but %s", lastLine(noLogin.Error()))
	}
	if err != nil {
		for _, e := range registrySays {
			if strings.Contains(err.Error(), e.code+":") {
				return Image{}, errors.New(e.means)
			}
		}
		if refused.MatchString(err.Error()) { // Amazon only gives the number
			return Image{}, errors.New("the registry needs a login that may read it")
		}
		return Image{}, errors.New(lastLine(err.Error()))
	}
	return Image{OS: r.Distro.PrettyName, Packages: r.packages()}, nil
}
