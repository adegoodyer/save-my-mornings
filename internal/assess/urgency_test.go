package assess

import "testing"

func TestUrgency(t *testing.T) {
	for _, tt := range []struct {
		verdict              Verdict
		gains, exposed, used string
		exploit              Exploit
		want                 Urgency
	}{
		{Affected, "control", "yes", "yes", NoneKnown, Urgent}, // being affected is enough
		{Affected, "data", "yes", "not_sure", Claimed, Urgent},
		{Affected, "control", "yes", "no", NoneKnown, Soon}, // nothing from an attacker gets to it
		{Affected, "control", "not_sure", "yes", NoneKnown, Soon},
		{Affected, "control", "no", "yes", Claimed, Soon}, // a claim raises nothing
		{Affected, "control", "no", "yes", Likely, Urgent},
		{Affected, "disruption", "yes", "yes", NoneKnown, Later},
		{Affected, "disruption", "no", "no", Confirmed, Urgent},
		{Affected, "little", "yes", "yes", NoneKnown, Later},
		{NotSure, "control", "yes", "yes", NoneKnown, Soon},
		{NotSure, "disruption", "yes", "yes", Confirmed, Soon},
		{NotSure, "little", "yes", "yes", NoneKnown, Later},
		{NotAffected, "control", "yes", "yes", Confirmed, Fine},
		{Unrelated, "control", "yes", "yes", Confirmed, Fine},
	} {
		if tt.verdict == NotSure {
			a := Assessment{Verdict: NotSure, Gains: tt.gains, PartMissing: true}
			want := Later
			if tt.exploit == Confirmed {
				want = Soon // worth a look, even if it's probably not there
			}
			if got := a.Urgency(tt.exploit); got != want {
				t.Errorf("%+v, without the part that has the fault: got %q", tt, got)
			}
		}
		a := Assessment{Verdict: tt.verdict, Gains: tt.gains, Answers: []Answer{{Question: "exposed", Answer: tt.exposed}, {Question: "attacker_input", Answer: tt.used}}}
		if got := a.Urgency(tt.exploit); got != tt.want {
			t.Errorf("%+v: got %q", tt, got)
		}
	}
}
