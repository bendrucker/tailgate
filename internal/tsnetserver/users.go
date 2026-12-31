package tsnetserver

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Users lists the people with an untagged device in the node's tailnet, by the
// same subject and login Identify gives them.
func (s *Server) Users(ctx context.Context) ([]auth.Identity, error) {
	lc, err := s.node.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: local client: %w", err)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: status: %w", err)
	}
	return tailnetUsers(st), nil
}

// tailnetUsers reads the people behind the untagged devices in st. A node
// shared in from another tailnet is left out, since its owner can't reach
// this one.
func tailnetUsers(st *ipnstate.Status) []auth.Identity {
	owners := map[tailcfg.UserID]bool{}
	nodes := []*ipnstate.PeerStatus{st.Self}
	for _, peer := range st.Peer {
		nodes = append(nodes, peer)
	}
	for _, n := range nodes {
		if n == nil || n.ShareeNode || (n.Tags != nil && n.Tags.Len() > 0) {
			continue
		}
		owners[n.UserID] = true
	}
	var users []auth.Identity
	for id := range owners {
		profile, ok := st.User[id]
		if !ok || id == 0 || profile.LoginName == "" {
			continue
		}
		users = append(users, auth.Identity{
			Subject: strconv.FormatInt(int64(id), 10),
			Email:   profile.LoginName,
			Claims:  map[string]any{"name": profile.DisplayName},
		})
	}
	slices.SortFunc(users, func(a, b auth.Identity) int { return strings.Compare(a.Email, b.Email) })
	return users
}
