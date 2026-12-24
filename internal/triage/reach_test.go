package triage

import (
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

// A private way in doesn't make a system private when there may be others that can't be read.
func TestAnUnreadableRouteIsNotPrivate(t *testing.T) {
	private := assess.Fact{Kind: "exposure", Text: "routes into the cluster lead to it (1), at a private address, so " + collect.FromItsNetwork}
	contour := assess.Fact{Kind: "exposure", Text: "the cluster has Contour, whose routes into it can't be read here. One may lead to it, even from the internet"}
	if !onlyPrivate([][]assess.Fact{{private}}) {
		t.Error("a private route alone isn't private")
	}
	if onlyPrivate([][]assess.Fact{{private, contour}}) {
		t.Error("it's called private, though a route that can't be read may lead to it")
	}
}
