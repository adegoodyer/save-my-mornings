package assess

import "slices"

// Exploit is what's known about an exploit.
type Exploit string

const (
	NoneKnown Exploit = "none known"
	Claimed   Exploit = "claimed"
	Likely    Exploit = "likely"
	Confirmed Exploit = "confirmed"
)

// Worse reports whether one is closer to an attack than another.
func Worse(a, b Exploit) bool {
	rank := []Exploit{NoneKnown, Claimed, Likely, Confirmed}
	return slices.Index(rank, a) > max(0, slices.Index(rank, b))
}

// Urgency says when a person needs to know.
type Urgency string

const (
	Urgent Urgency = "urgent" // at once, even at night
	Soon   Urgency = "soon"   // after quiet hours
	Later  Urgency = "later"  // no alert: it's in smm status
	Fine   Urgency = ""       // nothing to do
)

// Urgency of an assessment. It doesn't wait for an exploit: one only raises it.
func (a Assessment) Urgency(e Exploit) Urgency {
	if a.Verdict == NotAffected || a.Verdict == Unrelated {
		return Fine
	}
	serious := a.Gains == "control" || a.Gains == "data"
	exploited := e == Likely || e == Confirmed
	switch {
	case a.PartMissing && !exploited:
		return Later
	case a.Verdict == Affected && (exploited || serious && a.says("exposed", "yes") && !a.says("attacker_input", "no")):
		return Urgent
	case serious || exploited:
		return Soon
	default:
		return Later
	}
}

func (a Assessment) says(question, answer string) bool {
	for _, an := range a.Answers {
		if an.Question == question {
			return an.Answer == answer
		}
	}
	return false
}
