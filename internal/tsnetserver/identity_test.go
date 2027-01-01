package tsnetserver

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"github.com/bendrucker/tailgate/internal/auth"
)

func TestIdentityOf(t *testing.T) {
	added := time.Date(2026, time.March, 4, 9, 0, 0, 0, time.UTC)
	want := auth.Identity{
		Subject: "12345", Email: "you@example.com", Claims: map[string]any{"name": "You"},
		Origin: auth.Origin{Device: auth.Device{ID: "nLaptopCNTRL", Name: "laptop", Added: added}},
	}
	got, err := identityOf(&apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: "nLaptopCNTRL", Name: "laptop.example.ts.net.", ComputedName: "laptop", Created: added},
		UserProfile: &tailcfg.UserProfile{ID: 12345, LoginName: "you@example.com", DisplayName: "You"},
	})
	if err != nil {
		t.Fatalf("identityOf = %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("identityOf (-want +got):\n%s", diff)
	}
}

// Each refusal is an UnidentifiedError, which the authorization server shows the
// person, unlike a failed lookup's error.
func TestIdentityOfRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		who  *apitype.WhoIsResponse
	}{
		{name: "no response"},
		{
			name: "tagged node",
			who: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "server.example.ts.net.", Tags: []string{"tag:server"}},
				UserProfile: &tailcfg.UserProfile{ID: 1, LoginName: "tagged-devices"},
			},
		},
		{
			name: "funnel relay by capability",
			who: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "ingress.example.ts.net."},
				UserProfile: &tailcfg.UserProfile{ID: 7, LoginName: "relay@example.com"},
				CapMap:      tailcfg.PeerCapMap{peercap.Ingress: nil},
			},
		},
		{
			name: "funnel relay by node",
			who: &apitype.WhoIsResponse{
				Node:        &tailcfg.Node{Name: "ingress.example.ts.net.", UnsignedPeerAPIOnly: true},
				UserProfile: &tailcfg.UserProfile{ID: 7, LoginName: "relay@example.com"},
			},
		},
		{
			name: "no user behind the node",
			who:  &apitype.WhoIsResponse{Node: &tailcfg.Node{}, UserProfile: &tailcfg.UserProfile{}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := identityOf(tc.who)
			if _, ok := errors.AsType[*auth.UnidentifiedError](err); !ok {
				t.Errorf("identityOf error = %v, want an *auth.UnidentifiedError", err)
			}
		})
	}
}
