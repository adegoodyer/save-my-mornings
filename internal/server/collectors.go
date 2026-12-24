package server

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// InviteFor is how long a code works.
const InviteFor = time.Hour

// codes use Crockford's base32: no I, L, O or U, as they look like other letters.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var collectorName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// NewCode makes an invite code: 16 characters, or 80 bits, such as smm-K7QX-M2PF-9TRB-W4HJ.
func NewCode() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	var out strings.Builder
	out.WriteString("smm")
	for i, c := range b {
		if i%4 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(alphabet[c&31])
	}
	return out.String()
}

// hashCode makes a code the same however it's typed: smm-k7qx-..., K7QXM2PF... or with O for 0.
func hashCode(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	c = strings.TrimPrefix(c, "SMM")
	c = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(c)
	return hashOf(c)
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// newKey makes a collector's key. Only its hash is kept.
func newKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "smmk_" + base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) invite(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil || !collectorName.MatchString(in.Name) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "a collector's name is lower case letters, digits and dashes, up to 40, such as monitor"})
		return
	}
	code, now := NewCode(), s.Now()
	switch err := s.Store.Invite(r.Context(), in.Name, hashCode(code), now, now.Add(InviteFor)); {
	case errors.Is(err, store.ErrTaken):
		reply(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		s.Log.Info("invited a collector", "name", in.Name)
		reply(w, http.StatusOK, map[string]any{"name": in.Name, "code": code, "expires": now.Add(InviteFor)})
	}
}

func (s *Server) collectors(w http.ResponseWriter, r *http.Request) {
	all, err := s.Store.Collectors(r.Context())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if all == nil {
		all = []store.Collector{}
	}
	reply(w, http.StatusOK, all)
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	switch err := s.Store.Remove(r.Context(), name, s.Now()); {
	case errors.Is(err, sql.ErrNoRows):
		reply(w, http.StatusNotFound, map[string]string{"error": "no collector called " + name + " has joined"})
	case err != nil:
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		s.Log.Info("removed a collector", "name", name)
		reply(w, http.StatusOK, map[string]string{"removed": name})
	}
}

// join turns a code into a key. It's the one call that needs neither the server's token nor a
// key, so tries are limited.
func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	if !s.joins.allow(s.client(r), s.Now()) {
		reply(w, http.StatusTooManyRequests, map[string]string{"error": "too many tries. Wait a minute"})
		return
	}
	var in struct{ Code string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil || in.Code == "" {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send the code from smm server invite"})
		return
	}
	key := newKey()
	name, err := s.Store.Join(r.Context(), hashCode(in.Code), hashOf(key), s.Now())
	switch {
	case errors.Is(err, store.ErrCode), errors.Is(err, store.ErrTaken):
		s.Log.Warn("a join was refused", "client", s.client(r), "why", err.Error())
		reply(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case err != nil:
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		s.Log.Info("a collector joined", "name", name)
		reply(w, http.StatusOK, map[string]string{"name": name, "key": key})
	}
}

// check is a collector saying hello: it shows that its key works and when it was last heard from.
// collector passes a request on with the collector its key belongs to, which counts as hearing
// from it. Anything else it answers itself.
func (s *Server) collector(next func(http.ResponseWriter, *http.Request, store.Collector)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		c, err := s.Store.Heard(r.Context(), hashOf(key), s.Now())
		switch {
		case errors.Is(err, sql.ErrNoRows) && key != "" && s.Store.Removed(r.Context(), hashOf(key)):
			reply(w, http.StatusForbidden, map[string]string{"error": "this collector was removed from the server. To join again: smm server invite <name>, then smm collector join"})
		case errors.Is(err, sql.ErrNoRows):
			w.Header().Set("WWW-Authenticate", `Bearer realm="smm collectors"`)
			reply(w, http.StatusUnauthorized, map[string]string{"error": "the server doesn't know this collector's key"})
		case err != nil:
			reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		default:
			next(w, r, c)
		}
	}
}

func (s *Server) check(w http.ResponseWriter, _ *http.Request, c store.Collector) {
	reply(w, http.StatusOK, map[string]string{"name": c.Name, "server": s.Version})
}

// Containers is what a collector found in its machine's containers with --docker: an inventory
// for each, named as Docker names it, plus what it couldn't read.
type Containers struct {
	Containers []collect.Inventory `json:"containers"`
	Gaps       []string            `json:"gaps,omitempty"`
	// Images are the packages of the images that a cluster's containers run, by the key each
	// container has. Many run the same one, so they're only sent once
	Images map[string]collect.Image `json:"images,omitempty"`
	// Kernels are what a cluster's nodes have in theirs, by the name of the system
	Kernels map[string]string `json:"kernels,omitempty"`
}

// MaxReport is the most a collector may send about its machine. A busy server with thousands
// of packages sends well under 1 MB.
const MaxReport = 16 << 20

// MaxUnpacked is the most that a compressed report may hold: the packages of several hundred images.
const MaxUnpacked = 64 << 20

func (s *Server) report(w http.ResponseWriter, r *http.Request, c store.Collector) {
	var in struct {
		Machine, Version string
		Docker           *Containers // only with --docker
		Cluster          *Containers // instead of a machine, with --cluster
	}
	body := io.Reader(http.MaxBytesReader(w, r.Body, MaxReport))
	if r.Header.Get("Content-Encoding") == "gzip" {
		z, err := gzip.NewReader(body)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": "the report says it's compressed with gzip but isn't"})
			return
		}
		body = io.LimitReader(z, MaxUnpacked)
	}
	if err := json.NewDecoder(body).Decode(&in); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send what the machine script printed or what a cluster runs, of at most 16 MB and 64 MB once unpacked"})
		return
	}
	if in.Cluster != nil {
		s.clusterReport(w, r, c, in.Version, in.Machine != "" || in.Docker != nil, *in.Cluster)
		return
	}
	if _, err := collect.ParseMachine(c.Name, in.Machine); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	containers := ""
	if in.Docker != nil {
		b, err := json.Marshal(in.Docker)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		containers = string(b)
	}
	if err := s.Store.Report(r.Context(), store.Report{Collector: c.Name, At: s.Now(), Version: in.Version, Machine: in.Machine, Containers: containers}); err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.Log.Info("a collector reported", "name", c.Name, "version", in.Version)
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// clusterReport keeps what a cluster's collector found. A report with nothing in it is refused, as
// everything that was open in the cluster would be closed as gone.
func (s *Server) clusterReport(w http.ResponseWriter, r *http.Request, c store.Collector, version string, more bool, found Containers) {
	names := map[string]bool{}
	for _, i := range found.Containers {
		names[i.Name] = true
	}
	why := ""
	switch {
	case more:
		why = "a report is about a machine or a cluster, not both"
	case len(found.Containers) == 0:
		why = "the cluster's report has nothing in it"
	case names[""]:
		why = "something in the cluster's report has no name"
	}
	if why != "" {
		reply(w, http.StatusBadRequest, map[string]string{"error": why})
		return
	}
	b, err := json.Marshal(found)
	if err == nil {
		err = s.Store.Report(r.Context(), store.Report{Collector: c.Name, At: s.Now(), Version: version, Kind: store.KindCluster, Containers: string(b)})
	}
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.Log.Info("a collector reported", "name", c.Name, "version", version, "systems", len(found.Containers), "images", len(found.Images))
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// upload keeps a package list in CycloneDX, sent with smm upload from somewhere a collector
// can't run, such as CI. It replaces the system's last list or report.
func (s *Server) upload(w http.ResponseWriter, r *http.Request, c store.Collector) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxReport))
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send a CycloneDX package list in JSON, of at most 16 MB"})
		return
	}
	inv, err := collect.ParseCycloneDX(c.Name, raw)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "the package list can't be read: " + err.Error()})
		return
	}
	if err := s.Store.Report(r.Context(), store.Report{Collector: c.Name, At: s.Now(), Version: r.Header.Get("X-Smm-Version"), Machine: string(raw), Kind: store.KindUpload}); err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.Log.Info("a package list was uploaded", "name", c.Name, "packages", len(inv.Packages))
	reply(w, http.StatusOK, map[string]any{"ok": true, "packages": len(inv.Packages), "gaps": inv.Gaps})
}

// QuestionsFor is how long a question waits for an answer before the check gives up on it.
const QuestionsFor = 10 * time.Minute

// questions gives what the server is waiting for the collector to answer. With ?wait=50s it
// holds the request open until there's a question or the time is up, so an answer comes in
// seconds without the collector asking all the time.
func (s *Server) questions(w http.ResponseWriter, r *http.Request, c store.Collector) {
	wait, _ := time.ParseDuration(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), time.Minute)
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	tick := time.NewTicker(cmpOr(s.poll, time.Second))
	defer tick.Stop()
	for {
		qs, err := s.Store.Waiting(r.Context(), c.Name, s.Now().Add(-QuestionsFor))
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if len(qs) > 0 || ctx.Err() != nil {
			if qs == nil {
				qs = []store.Question{}
			}
			reply(w, http.StatusOK, map[string]any{"questions": qs})
			return
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, c store.Collector) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var in struct {
		Fact  *assess.Fact
		Error string
	}
	if err != nil || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in) != nil || (in.Fact == nil) == (in.Error == "") {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send a fact or why it couldn't be found out"})
		return
	}
	fact := ""
	if in.Fact != nil {
		b, err := json.Marshal(in.Fact)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		fact = string(b)
	}
	err = s.Store.Answer(r.Context(), c.Name, id, fact, in.Error, s.Now())
	switch {
	case errors.Is(err, store.ErrAnswered):
		reply(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		reply(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// client is who a request came from. Behind Traefik that's the first address it was forwarded for.
// client is who's asking. The X-Forwarded-For header is only believed when the request comes
// from one of the trusted proxies, because anybody can write one. Each proxy adds the address it
// was reached from, so the client is the last address that isn't another trusted proxy.
func (s *Server) client(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !s.trusted(host) {
		return host
	}
	var chain []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(h, ",") {
			if part = strings.TrimSpace(part); part != "" {
				chain = append(chain, part)
			}
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if !s.trusted(chain[i]) {
			return chain[i]
		}
		host = chain[i]
	}
	return host
}

func (s *Server) trusted(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range s.Proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// limiter allows so many tries a minute from each client and from everyone together.
type limiter struct {
	mu    sync.Mutex
	tries map[string][]time.Time
}

const (
	triesEach = 5
	triesAll  = 30
)

func (l *limiter) allow(who string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tries == nil {
		l.tries = map[string][]time.Time{}
	}
	recent := func(ts []time.Time) []time.Time {
		out := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < time.Minute {
				out = append(out, t)
			}
		}
		return out
	}
	l.tries[who], l.tries[""] = recent(l.tries[who]), recent(l.tries[""])
	if len(l.tries[who]) >= triesEach || len(l.tries[""]) >= triesAll {
		return false
	}
	l.tries[who], l.tries[""] = append(l.tries[who], now), append(l.tries[""], now)
	return true
}
