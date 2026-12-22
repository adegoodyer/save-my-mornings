package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func call(t *testing.T, h http.Handler, method, path, auth string, body any) (int, map[string]any) {
	t.Helper()
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	req := httptest.NewRequest(method, path, &b)
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestACollectorJoinsAndIsRemoved(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	h := s.Handler()

	code, body := call(t, h, "POST", "/api/v1/invites", s.Token, map[string]string{"name": "monitor"})
	if code != http.StatusOK || !regexp.MustCompile(`^smm(-[0-9A-HJKMNP-TV-Z]{4}){4}$`).MatchString(body["code"].(string)) {
		t.Fatalf("invite: %d, %v", code, body)
	}
	invite := body["code"].(string)
	if code, _ := call(t, h, "POST", "/api/v1/invites", "", map[string]string{"name": "x"}); code != http.StatusUnauthorized {
		t.Errorf("an invite without the server's token: %d", code)
	}

	// typed in lower case, without the dashes, with an O for a 0
	typed := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(invite, "smm-"), "-", ""))
	typed = strings.ReplaceAll(typed, "0", "o")
	code, body = call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": typed})
	if code != http.StatusOK || body["name"] != "monitor" || !strings.HasPrefix(body["key"].(string), "smmk_") {
		t.Fatalf("join: %d, %v", code, body)
	}
	key := body["key"].(string)
	if code, _ := call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": invite}); code != http.StatusForbidden {
		t.Errorf("the same code twice: %d", code)
	}

	clock = noon.Add(10 * time.Minute)
	if code, body := call(t, h, "GET", "/collector/v1/check", key, nil); code != http.StatusOK || body["name"] != "monitor" {
		t.Errorf("check: %d, %v", code, body)
	}
	if code, _ := call(t, h, "GET", "/collector/v1/check", "smmk_nobody", nil); code != http.StatusUnauthorized {
		t.Errorf("a key nobody has: %d", code)
	}
	req := httptest.NewRequest("GET", "/api/v1/collectors", nil)
	req.Header.Set("Authorization", "Bearer "+s.Token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), `"last_heard_from":"2031-01-10T12:10:00Z"`) {
		t.Errorf("collectors: %s", w.Body)
	}
	// a collector's key isn't the server's token
	if code, _ := call(t, h, "GET", "/api/v1/collectors", key, nil); code != http.StatusUnauthorized {
		t.Errorf("a collector's key on the API: %d", code)
	}

	if code, _ := call(t, h, "DELETE", "/api/v1/collectors/monitor", s.Token, nil); code != http.StatusOK {
		t.Errorf("remove: %d", code)
	}
	if code, body := call(t, h, "GET", "/collector/v1/check", key, nil); code != http.StatusForbidden || !strings.Contains(body["error"].(string), "was removed") {
		t.Errorf("after it was removed: %d, %v", code, body)
	}
	if code, _ := call(t, h, "DELETE", "/api/v1/collectors/monitor", s.Token, nil); code != http.StatusNotFound {
		t.Errorf("removed twice: %d", code)
	}
}

func TestInvitesRefuse(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	h := s.Handler()
	for _, name := range []string{"", "Monitor", "web server", "../x", strings.Repeat("a", 41)} {
		if code, _ := call(t, h, "POST", "/api/v1/invites", s.Token, map[string]string{"name": name}); code != http.StatusBadRequest {
			t.Errorf("%q: %d", name, code)
		}
	}
	_, body := call(t, h, "POST", "/api/v1/invites", s.Token, map[string]string{"name": "web"})
	clock = noon.Add(InviteFor)
	if code, body := call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": body["code"].(string)}); code != http.StatusForbidden || !strings.Contains(body["error"].(string), "within an hour") {
		t.Errorf("an hour later: %d, %v", code, body)
	}
}

// Codes can't be guessed: tries are limited for each address and for everyone.
func TestJoinsAreLimited(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	h := s.Handler()
	for i := range triesEach {
		if code, _ := call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": "smm-0000-0000-0000-000" + string(rune('0'+i))}); code != http.StatusForbidden {
			t.Fatalf("try %d: %d", i, code)
		}
	}
	if code, _ := call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": "x"}); code != http.StatusTooManyRequests {
		t.Errorf("one more: %d", code)
	}
	clock = noon.Add(time.Minute)
	if code, _ := call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": "x"}); code != http.StatusForbidden {
		t.Errorf("a minute later: %d", code)
	}
	var l limiter
	for i := range triesAll {
		if !l.allow(string(rune('a'+i%26))+string(rune('a'+i/26)), noon) {
			t.Fatalf("try %d from its own address", i)
		}
	}
	if l.allow("someone-new", noon) {
		t.Error("everyone together has no limit")
	}
}

func TestCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		c := NewCode()
		if seen[c] || len(c) != 23 {
			t.Fatalf("got %q", c)
		}
		seen[c] = true
	}
	if hashCode("smm-K7QX-M2PF-9TRB-W4HJ") != hashCode(" k7qxm2pf9trbw4hj ") {
		t.Error("the same code typed another way")
	}
}

func TestTheClientIsOnlyTakenFromTrustedProxies(t *testing.T) {
	s := &Server{Proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, tt := range []struct {
		remote, forwarded, want string
	}{
		{"203.0.113.50:4000", "198.51.100.9", "203.0.113.50"},              // not from a proxy, so the header is ignored
		{"10.1.2.3:4000", "", "10.1.2.3"},                                  // a proxy that didn't say
		{"10.1.2.3:4000", "198.51.100.9, 203.0.113.7", "203.0.113.7"},      // the client wrote the first one itself
		{"10.1.2.3:4000", "203.0.113.7, 10.0.0.5", "203.0.113.7"},          // two proxies
		{"10.1.2.3:4000", "10.0.0.9", "10.0.0.9"},                          // nothing but proxies
		{"[::ffff:10.1.2.3]:4000", "2001:db8::7", "2001:db8::7"},           // IPv4 written as IPv6
		{"10.1.2.3:4000", "not-an-address, 203.0.113.7", "203.0.113.7"},    // rubbish further back doesn't matter
		{"10.1.2.3:4000", "203.0.113.7, not-an-address", "not-an-address"}, // nor does it get trusted
	} {
		r := httptest.NewRequest("POST", "/collector/v1/join", nil)
		r.RemoteAddr = tt.remote
		if tt.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tt.forwarded)
		}
		if got := s.client(r); got != tt.want {
			t.Errorf("from %s with %q: got %s, want %s", tt.remote, tt.forwarded, got, tt.want)
		}
	}
	untrusting := &Server{}
	r := httptest.NewRequest("POST", "/collector/v1/join", nil)
	r.RemoteAddr = "10.1.2.3:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := untrusting.client(r); got != "10.1.2.3" {
		t.Errorf("with no trusted proxies the header should be ignored: %s", got)
	}
}
