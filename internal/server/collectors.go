package server

import (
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
	"regexp"
	"strings"
	"sync"
	"time"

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
	if !s.joins.allow(client(r), s.Now()) {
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
		s.Log.Warn("a join was refused", "client", client(r), "why", err.Error())
		reply(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case err != nil:
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		s.Log.Info("a collector joined", "name", name)
		reply(w, http.StatusOK, map[string]string{"name": name, "key": key})
	}
}

// check is a collector saying hello: it shows that its key works and when it was last heard from.
func (s *Server) check(w http.ResponseWriter, r *http.Request) {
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
		reply(w, http.StatusOK, map[string]string{"name": c.Name, "server": s.Version})
	}
}

// client is who a request came from. Behind Traefik that's the first address it was forwarded for.
func client(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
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
