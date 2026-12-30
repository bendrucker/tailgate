package authserver

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// GrantsPath lists the person's live grants and revokes them. Like
// /authorize it answers only a tailnet peer, and a person sees and revokes
// only the grants issued to them.
const GrantsPath = "/grants"

// grantsPage is the list of the person's grants.
type grantsPage struct {
	Person     string
	PersonName string
	Grants     []grantRow
}

type grantRow struct {
	ID         string
	ClientHost string
	Upstream   string
	Approved   string
	Refreshed  string
	Expires    string
}

func (s *Server) serveGrants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	identity, err := s.requester(r)
	switch {
	case errors.Is(err, errNoPeer):
		s.renderError(w, http.StatusForbidden, "Open this page from your tailnet", "Listing your grants requires knowing who you are, and only a connection from a device on the tailnet carries that.")
		return
	case errors.Is(err, errSignIn):
		s.renderSignIn(w)
		return
	case err != nil:
		s.renderFailure(w, http.StatusForbidden, "Not identified", "tailgate could not tell who is asking.", err)
		return
	}
	if r.Method == http.MethodPost {
		s.serveRevoke(w, r, identity)
		return
	}

	grants := s.tokens.Grants(identity.Subject)
	page := grantsPage{Person: identity.Email, PersonName: displayName(identity)}
	for _, g := range grants {
		page.Grants = append(page.Grants, grantRow{
			ID:         g.ID,
			ClientHost: clientHost(g.ClientID),
			Upstream:   strings.TrimPrefix(g.Resource, s.origin+upstreamPathPrefix),
			Approved:   formatTime(g.Approved),
			Refreshed:  formatTime(g.Refreshed),
			Expires:    formatTime(g.Expires),
		})
	}
	s.renderPage(w, http.StatusOK, "grants", page, "")
}

// serveRevoke revokes one of the person's grants and returns to the list. The
// form must come from tailgate's own origin, and the grant must be one issued
// to the person submitting it, so neither another site nor another tailnet
// member can revoke a grant.
func (s *Server) serveRevoke(w http.ResponseWriter, r *http.Request, identity auth.Identity) {
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
		s.renderError(w, http.StatusForbidden, "Revocation refused", "The form did not come from this page.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, http.StatusBadRequest, "Invalid form", "tailgate could not read the form.")
		return
	}
	id := r.PostForm.Get("grant")
	grants := s.tokens.Grants(identity.Subject)
	i := slices.IndexFunc(grants, func(g auth.GrantInfo) bool { return g.ID == id })
	if id == "" || i < 0 {
		s.renderError(w, http.StatusNotFound, "Grant not found", "The grant has already expired or been revoked.")
		return
	}
	if err := s.tokens.RevokeGrant(id); err != nil {
		s.logger.Error("grant revoked by its person, but the revocation was not saved", "client_id", logValue(grants[i].ClientID), "resource", logValue(grants[i].Resource), "sub", identity.Subject, "err", err)
		s.renderFailure(w, http.StatusInternalServerError, "Revoked, but not saved", "The grant no longer works, but tailgate could not save the revocation.", err)
		return
	}
	s.logger.Info("grant revoked by its person", "client_id", logValue(grants[i].ClientID), "resource", logValue(grants[i].Resource), "sub", identity.Subject)
	http.Redirect(w, r, GrantsPath, http.StatusSeeOther)
}

func clientHost(clientID string) string {
	parsed, err := url.Parse(clientID)
	if err != nil || parsed.Host == "" {
		return clientID
	}
	return parsed.Host
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("Jan 2, 2006 15:04 MST")
}
