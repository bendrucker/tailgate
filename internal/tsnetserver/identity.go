package tsnetserver

import (
	"context"
	"net/netip"
	"strconv"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Identify resolves a tailnet peer to the person behind it, for the
// authorization server. A lookup that fails returns WhoIs's error, and a
// node with no person behind it returns an [*auth.UnidentifiedError].
func (s *Server) Identify(ctx context.Context, peer netip.AddrPort) (auth.Identity, error) {
	who, err := s.WhoIs(ctx, peer)
	if err != nil {
		return auth.Identity{}, err
	}
	return identityOf(who)
}

// The subject is the bare decimal tailnet user ID, so an allowlist written for
// it needs no prefix, and the email is the tailnet login name.
//
// A Funnel connection never gets this far, since the router gives it no peer
// address. Were one to, its peer would be the Tailscale ingress relay, a node
// the tailnet admits only to reach peer APIs and which holds the ingress
// capability, so either mark refuses the peer here without relying on the
// router.
func identityOf(who *apitype.WhoIsResponse) (auth.Identity, error) {
	switch {
	case who == nil || who.Node == nil || who.UserProfile == nil:
		return auth.Identity{}, &auth.UnidentifiedError{Reason: "the tailnet reported no person behind the connection"}
	case who.Node.UnsignedPeerAPIOnly || who.CapMap.HasCapability(peercap.Ingress):
		return auth.Identity{}, &auth.UnidentifiedError{Reason: "a Funnel relay cannot authorize a client, since no person is behind it"}
	case who.Node.IsTagged():
		return auth.Identity{}, &auth.UnidentifiedError{Reason: "a tagged node cannot authorize a client, since no person is behind it"}
	case who.UserProfile.ID == 0 || who.UserProfile.LoginName == "":
		return auth.Identity{}, &auth.UnidentifiedError{Reason: "the tailnet reported no user behind the connection"}
	}
	return auth.Identity{
		Subject: strconv.FormatInt(int64(who.UserProfile.ID), 10),
		Email:   who.UserProfile.LoginName,
		Claims:  map[string]any{"name": who.UserProfile.DisplayName},
		Origin:  auth.Origin{Device: deviceOf(who.Node)},
	}, nil
}

// deviceOf names n as tailscale's own interfaces do: by machine name, by full
// domain name for a device of another tailnet, or by hostname without MagicDNS.
func deviceOf(n *tailcfg.Node) auth.Device {
	name := n.ComputedName
	if name == "" {
		name = strings.TrimSuffix(n.Name, ".")
	}
	return auth.Device{ID: string(n.StableID), Name: name, Added: n.Created}
}
