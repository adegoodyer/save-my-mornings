// Package assess decides whether a vulnerability affects one system. Claude weighs the
// evidence, then code checks what it says: an answer that doesn't hold up becomes "inconclusive".
package assess

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Verdict is what smm says about one system.
type Verdict string

const (
	Affected    Verdict = "affected"
	NotAffected Verdict = "not_affected"
	NotSure     Verdict = "not_sure"
	// Unrelated means the vulnerability is in other software, matched by a similar name.
	Unrelated Verdict = "unrelated"
)

// Trust says who a document comes from.
type Trust string

const (
	Vendor       Trust = "vendor"
	Distribution Trust = "distribution"
	Government   Trust = "government"
	Research     Trust = "research"
	Unofficial   Trust = "unofficial"
)

// CanClear reports whether a document can support "not affected".
func (t Trust) CanClear() bool { return t == Vendor || t == Distribution }

// Document is something published about the vulnerability, from its case file.
type Document struct {
	ID    string
	Trust Trust
	Text  string
}

// Fact is one thing known about the system.
type Fact struct {
	Kind string // package, kernel, module, setting, process, exposure, cpu, code, os, dockerfile
	Text string
}

// RelatedPackages is the kind of fact that lists what else is installed of the same software.
//
// It's a hint and never proof, as names don't say where code is: qemu-img has the code for
// reading DMG images, though there's a package called qemu-block-dmg. Alpine's krb5-libs has
// the library of the Kerberos admin server.
const RelatedPackages = "related packages"

// Request is everything the assessor gets to see.
type Request struct {
	CVE       string
	Documents []Document
	Facts     []Fact
}

// Assessment is a verdict with what it rests on.
type Assessment struct {
	Verdict   Verdict  `json:"verdict"`
	Reason    string   `json:"reason"`
	Gains     string   `json:"attacker_gains"`
	Answers   []Answer `json:"answers"`
	Away      string   `json:"unlikely"` // why the evidence points away from this system or "no"
	NextCheck string   `json:"next_check"`
	// CheckName says what to check: a module, a program, a port, a CPU feature or a program's
	// setting. Claude wrote it, so it's only ever compared with a fixed form.
	CheckName string `json:"check_name"`
	Fix       string `json:"fix"`
	// Overruled says why code changed Claude's verdict to "inconclusive".
	Overruled string  `json:"-"`
	Claimed   Verdict `json:"-"` // what Claude said
	// Unlikely means that the evidence points away from this system, such as by the part with
	// the fault not being installed. The verdict is still "inconclusive", but nobody needs to be told.
	Unlikely bool `json:"-"`
}

// Answer is one of the four questions, with quotes from the evidence.
type Answer struct {
	Question string  `json:"question"`
	Answer   string  `json:"answer"`
	Quotes   []Quote `json:"quotes"`
}

// Quote is copied from one piece of evidence.
type Quote struct {
	Evidence string `json:"evidence"`
	Text     string `json:"text"`
	From     string `json:"-"` // who says it or the kind of fact
}

// Model answers a prompt with JSON that fits a schema.
type Model interface {
	Ask(ctx context.Context, system, schema, input string) (json.RawMessage, error)
}

var (
	//go:embed system.md
	system string
	//go:embed schema.json
	schema string

	questions = []string{"present", "used", "attacker_input", "exposed"}
)

// evidence is a document or fact as Claude sees it. It's sent as JSON, so text in it
// can't pass for anything else.
type evidence struct {
	ID    string `json:"id"`
	About string `json:"about"` // "vulnerability" or "system"
	From  string `json:"from"`  // who says so, or the kind of fact
	Text  string `json:"text"`

	trust Trust
}

func (e evidence) isFact() bool { return e.About == "system" }

func (e evidence) isHint() bool { return e.isFact() && e.From == RelatedPackages }

// Rules changes when what Claude is asked does.
func Rules() string {
	sum := sha256.Sum256([]byte(system + schema))
	return hex.EncodeToString(sum[:4])
}

// Assess asks the model about one system and checks its answer.
func Assess(ctx context.Context, m Model, r Request) (Assessment, error) {
	ev := number(r)
	input, err := json.Marshal(map[string]any{"cve": r.CVE, "evidence": ev})
	if err != nil {
		return Assessment{}, err
	}
	raw, err := m.Ask(ctx, system, schemaFor(ev), string(input))
	if err != nil {
		return Assessment{}, err
	}
	var a Assessment
	if err := json.Unmarshal(raw, &a); err != nil {
		return Assessment{}, fmt.Errorf("the answer isn't an assessment: %w", err)
	}
	a.Claimed = a.Verdict
	if err := check(a, ev); err != nil {
		a.Verdict, a.Overruled = NotSure, err.Error()
	}
	for i := range a.Answers {
		for j, q := range a.Answers[i].Quotes {
			for _, e := range ev {
				if e.ID == q.Evidence {
					a.Answers[i].Quotes[j].From = e.From
				}
			}
		}
	}
	a.Unlikely = a.Verdict == NotSure && pointsAway(a, ev)
	return a, nil
}

func number(r Request) []evidence {
	var ev []evidence
	add := func(e evidence) {
		e.ID = fmt.Sprintf("E%d", len(ev)+1)
		ev = append(ev, e)
	}
	for _, d := range r.Documents {
		add(evidence{About: "vulnerability", From: fmt.Sprintf("%s (%s)", d.ID, d.Trust), Text: d.Text, trust: d.Trust})
	}
	for _, f := range r.Facts {
		add(evidence{About: "system", From: f.Kind, Text: f.Text})
	}
	return ev
}

// schemaFor allows quotes only from the evidence there is. Left to write freely, Claude
// describes the evidence in place of giving its ID.
func schemaFor(ev []evidence) string {
	ids := make([]string, len(ev))
	for i, e := range ev {
		ids[i] = strconv.Quote(e.ID)
	}
	return strings.Replace(schema, `"EVIDENCE_IDS"`, strings.Join(ids, ", "), 1)
}

// check holds an answer to the rules. Any failure makes the verdict "inconclusive".
func check(a Assessment, ev []evidence) error {
	byID := map[string]evidence{}
	for _, e := range ev {
		byID[e.ID] = e
	}
	answers := map[string]Answer{}
	for _, an := range a.Answers {
		if _, twice := answers[an.Question]; twice || !slices.Contains(questions, an.Question) {
			return fmt.Errorf("the question %q is unknown or answered twice", an.Question)
		}
		answers[an.Question] = an
		for _, q := range an.Quotes {
			e, ok := byID[q.Evidence]
			if !ok {
				return fmt.Errorf("%s quotes %s, which doesn't exist", an.Question, q.Evidence)
			}
			if squash(q.Text) == "" || !strings.Contains(squash(e.Text), squash(q.Text)) {
				return fmt.Errorf("%s quotes words that aren't in %s", an.Question, q.Evidence)
			}
		}
	}
	if len(answers) != len(questions) {
		return errors.New("a question wasn't answered")
	}

	switch a.Verdict {
	case NotSure:
		return nil
	case Affected:
		if p := answers["present"]; p.Answer != "yes" || !cites(p, byID, evidence.isFact) {
			return errors.New("nothing about the system shows the vulnerable software is present")
		}
		return nil
	case NotAffected:
		for _, an := range answers {
			if an.Answer == "no" && clears(an, byID) {
				return nil
			}
		}
		for _, an := range answers {
			if an.Answer == "no" && cites(an, byID, evidence.isHint) {
				return errHint
			}
		}
		return errors.New("\"not affected\" needs a fact about the system and a vendor or distribution document, with nothing less trusted")
	case Unrelated:
		// nobody publishes a list of what their product isn't, so this rests on the names:
		// what the document says is at fault and what the system has
		p := answers["present"]
		if cites(p, byID, evidence.isHint) {
			return errHint
		}
		if p.Answer != "no" || !cites(p, byID, evidence.isFact) || !cites(p, byID, func(e evidence) bool { return e.trust.CanClear() }) {
			return errors.New("\"unrelated\" needs the software the vendor names and the software the system has")
		}
		return nil
	default:
		return fmt.Errorf("unknown verdict %q", a.Verdict)
	}
}

// clears reports whether a "no" is enough for "not affected": a fact, a trusted document
// that gives the fact its meaning and no quote from anyone else.
func clears(an Answer, byID map[string]evidence) bool {
	for _, q := range an.Quotes {
		if e := byID[q.Evidence]; e.isHint() || !e.isFact() && !e.trust.CanClear() {
			return false
		}
	}
	return cites(an, byID, evidence.isFact) && cites(an, byID, func(e evidence) bool { return !e.isFact() })
}

var errHint = errors.New("which packages are installed is a hint about where the fault is and not proof")

// pointsAway reports whether the answer says, with quotes that are real, that a fact about
// the system speaks against it and that a trusted document gives the fact its meaning. Saying
// that something is unlikely isn't enough.
func pointsAway(a Assessment, ev []evidence) bool {
	byID := map[string]evidence{}
	for _, e := range ev {
		byID[e.ID] = e
	}
	real := func(an Answer) bool {
		return !slices.ContainsFunc(an.Quotes, func(q Quote) bool {
			text := squash(q.Text)
			return text == "" || !strings.Contains(squash(byID[q.Evidence].Text), text)
		})
	}
	trusted := func(e evidence) bool { return !e.isFact() && e.trust.CanClear() }
	claimed := a.Away != "" && a.Away != "no"
	for _, an := range a.Answers {
		if an.Question != "present" && an.Question != "used" || an.Answer == "yes" || !real(an) || !cites(an, byID, trusted) {
			continue
		}
		if claimed && cites(an, byID, evidence.isFact) || an.Question == "present" && an.Answer == "no" && cites(an, byID, evidence.isHint) {
			return true
		}
	}
	return false
}

func cites(an Answer, byID map[string]evidence, want func(evidence) bool) bool {
	return slices.ContainsFunc(an.Quotes, func(q Quote) bool { return want(byID[q.Evidence]) })
}

// squash ignores how text is wrapped.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }
