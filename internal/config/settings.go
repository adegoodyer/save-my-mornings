package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the time zones, as the server's image has none
)

// Setting is one that can be changed. Everything about it is here: smm config list, the check
// on a value and the error for a misspelt one all read this.
type Setting struct {
	Key, Default, Help string
	check              func(string) error
}

// Settings are all of them.
var Settings = []Setting{
	{"claude.config_dir", "", "which Claude login to use, as a folder. Empty for the usual one", nil},
	{"claude.model", "sonnet", "the model that weighs the evidence", word},
	{"claude.parallel", "8", "Claude calls at once, up to 16", between(1, 16)},
	{"claude.timeout", "2m", "for each call", atLeast(10 * time.Second)},
	{"claude.daily_limit", "none", "the most questions smm check may ask Claude in 24 hours, if you need a limit", orNone(between(1, 100_000))},
	{"find.catch_up", "2d", "how far back the first check looks", atLeast(time.Hour)},
	{"fresh_for.sources", "1h", "how long a download counts as current", atLeast(time.Minute)},
	{"fresh_for.checks", "25h", "after this, smm status says that it's out of date", atLeast(time.Hour)},
	{"mute.longest", "90d", "the longest that smm mute can hide something", atLeast(24 * time.Hour)},
	{"keep.runs", "90d", "what each check did and when", atLeast(24 * time.Hour)},
	{"keep.downloads", "30d", "copies of public pages", atLeast(24 * time.Hour)},
	{"alerts.on", "urgent, soon", "for smm server: which urgencies are sent to Slack", urgencies},
	{"alerts.quiet_hours", "22:00-07:00", "for smm server: when messages wait, as from-until. The morning message goes when they end", hours},
	{"alerts.wake_for", "urgent", "for smm server: what is still sent during quiet hours: urgent or none", wakeFor},
	{"alerts.timezone", "UTC", "for smm server: the time zone of the quiet hours, such as Europe/London", timezone},
	{"collectors.silent_after", "1d", "for smm server: how long a collector can be quiet before you're told", atLeast(time.Hour)},
	{"heartbeat.url", "none", "for smm server: an address it contacts after each run, so that a separate monitor notices if it stops", httpsOrNone},
	{"server.trusted_proxies", "none", "for smm server: the proxies in front of it, such as 10.0.0.0/8, whose X-Forwarded-For header it believes", orNone(prefixes)},
}

// Urgencies reads a list such as "urgent, soon". None is empty.
func Urgencies(v string) ([]string, error) {
	if strings.TrimSpace(v) == "none" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "urgent" && part != "soon" {
			return nil, fmt.Errorf("%q isn't urgent or soon", part)
		}
		if !slices.Contains(out, part) {
			out = append(out, part)
		}
	}
	return out, nil
}

func urgencies(v string) error {
	_, err := Urgencies(v)
	if err != nil {
		return fmt.Errorf("%w. Give urgent, soon or both. For nothing, give none", err)
	}
	return nil
}

func httpsOrNone(v string) error {
	if v == "none" {
		return nil
	}
	if u, err := url.Parse(v); err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("has to be an address starting with https://. For none, give none")
	}
	return nil
}

func wakeFor(v string) error {
	if v = strings.TrimSpace(v); v != "urgent" && v != "none" {
		return errors.New("has to be urgent or none. What's marked soon always waits for the morning message")
	}
	return nil
}

// Hours reads quiet hours such as "22:00-07:00" as minutes after midnight. None gives ok false.
func Hours(v string) (from, until int, ok bool, err error) {
	if strings.TrimSpace(v) == "none" {
		return 0, 0, false, nil
	}
	a, b, found := strings.Cut(strings.TrimSpace(v), "-")
	if !found {
		return 0, 0, false, errors.New("has to be from-until, such as 22:00-07:00. For none, give none")
	}
	minutes := func(s string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(s))
		if err != nil {
			return 0, fmt.Errorf("%q isn't a time such as 07:00", s)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	if from, err = minutes(a); err != nil {
		return 0, 0, false, err
	}
	if until, err = minutes(b); err != nil {
		return 0, 0, false, err
	}
	if from == until {
		return 0, 0, false, errors.New("starts and ends at the same time. For none, give none")
	}
	return from, until, true, nil
}

func hours(v string) error {
	_, _, _, err := Hours(v)
	return err
}

func timezone(v string) error {
	if _, err := time.LoadLocation(v); err != nil || v == "" || v == "Local" {
		return errors.New("isn't a time zone such as UTC or Europe/London")
	}
	return nil
}

func prefixes(v string) error {
	_, err := Prefixes(v)
	return err
}

// Prefixes reads a list of addresses and ranges, such as "10.0.0.0/8, 192.168.1.5". None is empty.
func Prefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if v == "none" || strings.TrimSpace(v) == "" {
		return nil, nil
	}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			return nil, fmt.Errorf("%q isn't an address or a range such as 10.0.0.0/8", part)
		}
	}
	return out, nil
}

func word(v string) error {
	if !regexp.MustCompile(`^[A-Za-z0-9][\w.\[\]-]*$`).MatchString(v) {
		return errors.New("isn't a name")
	}
	return nil
}

// orNone also takes "none", which is read as 0.
func orNone(check func(string) error) func(string) error {
	return func(v string) error {
		if v == "none" {
			return nil
		}
		if err := check(v); err != nil {
			return fmt.Errorf("%w or none", err)
		}
		return nil
	}
}

func between(low, high int) func(string) error {
	return func(v string) error {
		if n, err := strconv.Atoi(v); err != nil || n < low || n > high {
			return fmt.Errorf("has to be a number from %d to %d", low, high)
		}
		return nil
	}
}

func atLeast(low time.Duration) func(string) error {
	return func(v string) error {
		d, err := Duration(v)
		if err != nil {
			return errors.New("has to be a length of time, such as 7d or 12h")
		}
		if d < low {
			return fmt.Errorf("has to be at least %s", short(low))
		}
		return nil
	}
}

func short(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	}
	s := strings.Replace(d.String(), "m0s", "m", 1)
	return strings.Replace(s, "h0m", "h", 1)
}

// Find gives a setting by its key. For one that doesn't exist it suggests the nearest.
func Find(key string) (Setting, error) {
	best, distance := "", 4
	for _, s := range Settings {
		if s.Key == key {
			return s, nil
		}
		// the group may be left out: model for claude.model
		_, name, _ := strings.Cut(s.Key, ".")
		if d := min(apart(key, s.Key), apart(key, name)); d < distance {
			best, distance = s.Key, d
		}
	}
	if best != "" {
		return Setting{}, fmt.Errorf("%s isn't a setting. Did you mean %s?", key, best)
	}
	return Setting{}, fmt.Errorf("%s isn't a setting. To see them all: smm config list", key)
}

// Check reports what's wrong with a value.
func (s Setting) Check(v string) error {
	if s.check == nil {
		return nil
	}
	if err := s.check(v); err != nil {
		return fmt.Errorf("%s is %q, but it %w", s.Key, v, err)
	}
	return nil
}

// Env is the variable that sets it for one run.
func (s Setting) Env() string {
	return "SMM_" + strings.ToUpper(strings.ReplaceAll(s.Key, ".", "_"))
}

// Value is what a setting is and why.
type Value struct {
	Setting
	Value, From string
}

// resolve takes a setting from the first place that has it.
func resolve(s Setting, profile string, own, defaults map[string]string) (Value, error) {
	v := Value{Setting: s, Value: s.Default, From: "built in"}
	if d, ok := defaults[s.Key]; ok {
		v.Value, v.From = d, "defaults"
	}
	if d, ok := own[s.Key]; ok {
		v.Value, v.From = d, "profile "+profile
	}
	if d, ok := os.LookupEnv(s.Env()); ok {
		v.Value, v.From = d, s.Env()
	}
	if v.Value == s.Default {
		return v, nil
	}
	if err := s.Check(v.Value); err != nil {
		return v, fmt.Errorf("%w (from %s)", err, v.From)
	}
	return v, nil
}

// apart counts the letters to change to get from one word to the other.
func apart(a, b string) int {
	row := make([]int, len(b)+1)
	for i := range row {
		row[i] = i
	}
	for i := range len(a) {
		last := row[0]
		row[0] = i + 1
		for j := range len(b) {
			cost := last
			if a[i] != b[j] {
				cost++
			}
			last = row[j+1]
			row[j+1] = min(cost, row[j]+1, last+1)
		}
	}
	return row[len(b)]
}

// Get gives a resolved value.
func (p Profile) Get(key string) string {
	i := slices.IndexFunc(p.Values, func(v Value) bool { return v.Key == key })
	if i < 0 {
		panic("no setting " + key) // a mistake in the code, which any test would find
	}
	return p.Values[i].Value
}

// Int gives one that's a number. None is 0.
func (p Profile) Int(key string) int {
	n, _ := strconv.Atoi(p.Get(key)) // checked when it was read
	return n
}

// Lasting gives one that's a length of time.
func (p Profile) Lasting(key string) time.Duration {
	d, _ := Duration(p.Get(key))
	return d
}

// Duration reads a time such as 7d or 12h.
func Duration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err == nil && n > 0 && n < 10_000 {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	} else if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d, nil
	}
	return 0, fmt.Errorf("%q isn't a length of time, such as 7d or 12h", s)
}

// sorted gives the settings in the order they're listed.
func sorted(values []Value) []Value {
	at := func(key string) int { return slices.IndexFunc(Settings, func(s Setting) bool { return s.Key == key }) }
	slices.SortFunc(values, func(a, b Value) int { return cmp.Compare(at(a.Key), at(b.Key)) })
	return values
}
