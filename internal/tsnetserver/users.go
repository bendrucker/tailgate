package tsnetserver

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Users lists the people with an untagged device in the node's tailnet, by the
// same subject and login Identify gives them.
func (s *Server) Users(ctx context.Context) ([]auth.Identity, error) {
	st, err := s.status(ctx)
	if err != nil {
		return nil, err
	}
	return tailnetUsers(st), nil
}

func (s *Server) status(ctx context.Context) (*ipnstate.Status, error) {
	lc, err := s.node.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: local client: %w", err)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: status: %w", err)
	}
	return st, nil
}

// Member reports whether the person with subject, as Identify gives it, still
// has an untagged device in the node's network map.
func (s *Server) Member(ctx context.Context, subject string) (bool, error) {
	st, err := s.status(ctx)
	if err != nil {
		return false, err
	}
	return hasDevice(st, subject)
}

// hasDevice looks for subject's devices in st, and refuses to answer from a
// node that is not running on a network map, where everyone would look gone.
// It counts the devices a person could approve a client from, which includes
// one the node is shared with and leaves out the node itself.
func hasDevice(st *ipnstate.Status, subject string) (bool, error) {
	if st.BackendState != ipn.Running.String() || st.CurrentTailnet == nil {
		return false, fmt.Errorf("tsnetserver: no current network map, backend is %q", st.BackendState)
	}
	for _, peer := range st.Peer {
		tagged := peer.Tags != nil && peer.Tags.Len() > 0
		if !tagged && peer.UserID != 0 && strconv.FormatInt(int64(peer.UserID), 10) == subject {
			return true, nil
		}
	}
	return false, nil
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
