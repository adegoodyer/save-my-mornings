package investigate

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Web fetches public pages and keeps copies. It can't reach the network it runs in: some
// addresses come from pages that anyone can write.
type Web struct {
	Dir    string          // where copies are kept
	Fresh  time.Duration   // how long a copy will do; default an hour
	Keep   time.Duration   // how long an unused copy stays; default 30 days
	Waits  []time.Duration // before each new try of a page that nothing can go on without; default none
	client *http.Client
	kept   sync.Map // lists that were read, by address
	seen   sync.Map // advisories from GitHub's list, by ID, as asking for each counts towards its limit
	asked  answers
	busy   sync.Map // a lock for each address, so that it's fetched once and not by everyone at the same time
}

const maxPage = 64 << 20

var errNotFound = errors.New("not found")

// ErrLimit is GitHub's answer to somebody without a login who asks often.
var ErrLimit = errors.New("GitHub's limit of requests for this hour is used up. With a login it's higher: set GITHUB_TOKEN, such as to what gh auth token prints")

// NewWeb makes one that keeps copies in dir.
func NewWeb(dir string, fresh time.Duration) *Web {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: onlyPublic}
	return &Web{Dir: dir, Fresh: fresh, client: &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, MaxIdleConnsPerHost: 4, ForceAttemptHTTP2: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return checkURL(r.URL)
		},
	}}
}

// onlyPublic is asked about the address a name turned out to be, so a public name that
// points inside doesn't get through.
func onlyPublic(_, address string, _ syscall.RawConn) error {
	a, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !public(a.Addr()) {
		return fmt.Errorf("%s isn't a public address", a.Addr())
	}
	return nil
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

func checkURL(u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return fmt.Errorf("%s isn't an ordinary https address", u.Redacted())
	}
	return nil
}

// Get gives a page, from a copy if it's fresh. A page that isn't there is errNotFound. If
// the site can't be reached, an older copy will do, with the error.
func (w *Web) Get(ctx context.Context, address string) ([]byte, error) {
	return w.get(ctx, address, maxPage)
}

func (w *Web) get(ctx context.Context, address string, most int64) ([]byte, error) {
	file, err := w.fetch(ctx, address, most)
	if file == "" {
		return nil, err
	}
	b, readErr := os.ReadFile(file)
	return b, errors.Join(err, readErr)
}

// fetch is get for a page that's too big to hold in memory. It gives the file with the copy, which
// is empty when there's none to use.
func (w *Web) fetch(ctx context.Context, address string, most int64) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	if err := checkURL(u); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(address))
	file := filepath.Join(w.Dir, hex.EncodeToString(sum[:]))
	lock, _ := w.busy.LoadOrStore(address, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()
	fresh := w.Fresh
	if fresh == 0 {
		fresh = time.Hour
	}
	old := "" // the copy there is, if any
	if info, err := os.Stat(file); err == nil {
		if old = file; time.Since(info.ModTime()) < fresh {
			return old, nil
		}
	}

	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; smm)")
	if u.Hostname() == "api.github.com" {
		// a redirect to another site doesn't take it along
		if token := cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN")); token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
	}
	tag, _ := os.ReadFile(file + ".etag")
	if old != "" && len(tag) > 0 {
		r.Header.Set("If-None-Match", string(tag))
	}
	var refused error // what the site answered instead of the page, if anything
	resp, err := w.client.Do(r)
	if err != nil {
		if ctx.Err() == nil { // otherwise we stopped asking, which says nothing about the site
			w.asked.note(u.Hostname(), err)
		}
		return old, err
	}
	defer func() { _ = resp.Body.Close() }()
	defer func() {
		if ctx.Err() == nil {
			w.asked.note(u.Hostname(), refused)
		}
	}()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		now := time.Now()
		return old, os.Chtimes(file, now, now)
	case resp.StatusCode == http.StatusNotFound:
		return "", errNotFound
	case resp.StatusCode != http.StatusOK:
		err := fmt.Errorf("%s answered %s", u.Hostname(), resp.Status)
		if resp.Header.Get("X-RateLimit-Remaining") == "0" {
			err = ErrLimit
		}
		refused = err
		return old, err
	}
	if err := os.MkdirAll(w.Dir, 0o700); err != nil {
		return "", err
	}
	err = replace(file, func(f io.Writer) error {
		n, err := io.Copy(f, io.LimitReader(resp.Body, most+1))
		if err == nil && n > most {
			err = fmt.Errorf("%s is too big", u.Redacted())
		}
		refused = err
		if err == nil {
			// the old tag goes before the new page is put in place: if this stops halfway, the page
			// is only fetched again
			_ = os.Remove(file + ".etag")
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return file, replace(file+".etag", func(f io.Writer) error {
		_, err := io.WriteString(f, resp.Header.Get("ETag"))
		return err
	})
}

// answers notes which sites answered. A page that isn't there is an answer too.
type answers struct {
	sync.Mutex
	hosts map[string]error
}

func (a *answers) note(host string, err error) {
	a.Lock()
	defer a.Unlock()
	if a.hosts == nil {
		a.hosts = map[string]error{}
	}
	if before, ok := a.hosts[host]; ok && before == nil {
		return // it answered something else, so it isn't down
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the address says nothing that the site's name doesn't
	}
	a.hosts[host] = err
}

// Answers gives the sites that were asked for something since the last call. The error is nil if
// a site answered at least once. A copy that's still fresh doesn't ask.
func (w *Web) Answers() map[string]error {
	w.asked.Lock()
	defer w.asked.Unlock()
	out := w.asked.hosts
	w.asked.hosts = nil
	return out
}

type list struct {
	sync.Mutex
	at  time.Time
	all any
}

// remember keeps what was read from a big list for as long as a copy of it is fresh.
func remember[T any](ctx context.Context, w *Web, address string, most int64, read func([]byte) (T, error)) (T, error) {
	return rememberFile(ctx, w, address, most, func(f io.Reader) (T, error) {
		raw, err := io.ReadAll(f)
		if err != nil {
			var none T
			return none, err
		}
		return read(raw)
	})
}

// rememberFile is remember for a list that's too big to hold in memory while it's read.
func rememberFile[T any](ctx context.Context, w *Web, address string, most int64, read func(io.Reader) (T, error)) (T, error) {
	k, _ := w.kept.LoadOrStore(address, &list{})
	l := k.(*list)
	l.Lock()
	defer l.Unlock()
	if old, ok := l.all.(T); ok && time.Since(l.at) < cmp.Or(w.Fresh, time.Hour) {
		return old, nil
	}
	var none T
	file, err := w.fetch(ctx, address, most)
	if file == "" {
		return none, err
	}
	f, openErr := os.Open(file)
	if openErr != nil {
		return none, openErr
	}
	defer func() { _ = f.Close() }()
	all, readErr := read(f)
	if readErr != nil {
		return none, readErr
	}
	if err == nil { // an old copy will do for now, but it's tried again next time
		l.all, l.at = all, time.Now()
	}
	return all, err
}

// unfinished starts the name of a file that's still being written. Copies are named by a hash, so none of them starts with it.
const unfinished = "new-"

// replace writes a file in one step, so that another smm never reads half of it.
func replace(file string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(file), unfinished)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err := errors.Join(write(f), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// DropUnfinished deletes downloads that were cut off when smm was killed. Only call it while nothing
// else uses the folder, as it can't tell them from downloads that are still going.
func (w *Web) DropUnfinished() error {
	files, err := os.ReadDir(w.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, f := range files {
		if f.Type().IsRegular() && strings.HasPrefix(f.Name(), unfinished) {
			err = errors.Join(err, os.Remove(filepath.Join(w.Dir, f.Name())))
		}
	}
	return err
}

// Tidy deletes copies that nothing has used for a while. A copy that's still in use is
// fetched again before it gets that old.
func (w *Web) Tidy(now time.Time) error {
	files, err := os.ReadDir(w.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	old := now.Add(-cmp.Or(w.Keep, 30*24*time.Hour))
	for _, f := range files {
		if info, infoErr := f.Info(); infoErr == nil && info.Mode().IsRegular() && info.ModTime().Before(old) {
			err = errors.Join(err, os.Remove(filepath.Join(w.Dir, f.Name())))
		}
	}
	return err
}
