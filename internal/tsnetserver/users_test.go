package tsnetserver

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/ipn"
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

func TestHasDevice(t *testing.T) {
	tags := views.SliceOf([]string{"tag:server"})
	running := func(edit func(*ipnstate.Status)) *ipnstate.Status {
		st := &ipnstate.Status{
			BackendState:   ipn.Running.String(),
			CurrentTailnet: &ipnstate.TailnetStatus{},
			Self:           &ipnstate.PeerStatus{UserID: 1},
			Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				key.NewNode().Public(): {UserID: 2, Expired: true},
				key.NewNode().Public(): {UserID: 3, Tags: &tags},
				key.NewNode().Public(): {UserID: 4, ShareeNode: true},
			},
			User: map[tailcfg.UserID]tailcfg.UserProfile{5: {ID: 5, LoginName: "left@example.com"}},
		}
		if edit != nil {
			edit(st)
		}
		return st
	}
	for _, tc := range []struct {
		name    string
		status  *ipnstate.Status
		subject string
		want    bool
		wantErr bool
	}{
		{name: "only the node itself", status: running(nil), subject: "1"},
		{name: "a peer whose key expired", status: running(nil), subject: "2", want: true},
		{name: "only a tagged device", status: running(nil), subject: "3"},
		{name: "a user the node is shared with", status: running(nil), subject: "4", want: true},
		{name: "a profile with no device", status: running(nil), subject: "5"},
		{name: "a subject that is not a user ID", status: running(nil), subject: "you"},
		{name: "a node that needs to log in", status: running(func(st *ipnstate.Status) { st.BackendState = ipn.NeedsLogin.String() }), subject: "2", wantErr: true},
		{name: "a node with no network map", status: running(func(st *ipnstate.Status) { st.CurrentTailnet = nil }), subject: "2", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hasDevice(tc.status, tc.subject)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("hasDevice = %v, %v, want %v, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
