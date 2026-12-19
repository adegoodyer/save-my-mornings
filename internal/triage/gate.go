package triage

import (
	"context"
	"encoding/json"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Gate is what every Claude call goes through: so many at once and, for a check, so many a
// day.
type Gate struct {
	slots chan struct{}
	// Count is asked before each call. An error stops it.
	Count func(context.Context) error
}

// NewGate lets so many through at once.
func NewGate(parallel int) *Gate { return &Gate{slots: make(chan struct{}, max(1, parallel))} }

// Through puts a model behind the gate.
func (g *Gate) Through(m assess.Model) assess.Model { return gated{g, m} }

type gated struct {
	gate  *Gate
	model assess.Model
}

func (g gated) Ask(ctx context.Context, system, schema, input string) (json.RawMessage, error) {
	select {
	case g.gate.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-g.gate.slots }()
	if g.gate.Count != nil {
		if err := g.gate.Count(ctx); err != nil {
			return nil, err
		}
	}
	return g.model.Ask(ctx, system, schema, input)
}
