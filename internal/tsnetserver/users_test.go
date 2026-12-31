package tsnetserver

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"

	"github.com/bendrucker/tailgate/internal/auth"
)

func TestTailnetUsers(t *testing.T) {
	tags := views.SliceOf([]string{"tag:server"})
	node := func(user tailcfg.UserID) *ipnstate.PeerStatus { return &ipnstate.PeerStatus{UserID: user} }
	tagged := &ipnstate.PeerStatus{UserID: 4, Tags: &tags}
	shared := &ipnstate.PeerStatus{UserID: 5, ShareeNode: true}
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{UserID: 4, Tags: &tags},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): node(1),
			key.NewNode().Public(): node(1),
			key.NewNode().Public(): node(2),
			key.NewNode().Public(): node(3),
			key.NewNode().Public(): tagged,
			key.NewNode().Public(): shared,
		},
		User: map[tailcfg.UserID]tailcfg.UserProfile{
			1: {ID: 1, LoginName: "you@example.com", DisplayName: "You"},
			2: {ID: 2, LoginName: "alice@example.com", DisplayName: "Alice"},
			4: {ID: 4, LoginName: "tagged-devices"},
			5: {ID: 5, LoginName: "sharer@other.example"},
		},
	}
	want := []auth.Identity{
		{Subject: "2", Email: "alice@example.com", Claims: map[string]any{"name": "Alice"}},
		{Subject: "1", Email: "you@example.com", Claims: map[string]any{"name": "You"}},
	}
	if diff := cmp.Diff(want, tailnetUsers(st)); diff != "" {
		t.Errorf("tailnetUsers (-want +got):\n%s", diff)
	}
}
