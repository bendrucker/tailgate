package authserver

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// GrantsPath lists the person's live grants, and renames and revokes them. Like
// /authorize it answers only a person the consent profile identifies, who
// sees and revokes only the grants issued to them.
const GrantsPath = "/grants"

// grantsPage is the list of the person's grants.
type grantsPage struct {
	Person     string
	PersonName string
	Grants     []grantRow
}

type grantRow struct {
	ID         string
	Name       string
	ClientHost string
	Upstream   string
	Device     string
	Added      stamp
	// PasskeyOnly is an approval with no tailnet device, from Addr when known.
	PasskeyOnly bool
	Addr        string
	Approved    stamp
	Refreshed   stamp
	Expires     string
}

func (s *Server) serveGrants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	identity, err := s.profile.identify(r)
	if err != nil {
		s.refuse(w, err)
		return
	}
	if r.Method == http.MethodPost {
		s.serveGrantChange(w, r, identity)
		return
	}

	grants := s.tokens.Grants(identity.Subject)
	now := s.now()
	page := grantsPage{Person: identity.Email, PersonName: displayName(identity)}
	for _, g := range grants {
		page.Grants = append(page.Grants, grantRow{
			ID:          g.ID,
			Name:        g.Name,
			ClientHost:  clientHost(g.ClientID),
			Upstream:    strings.TrimPrefix(g.Resource, s.origin+upstreamPathPrefix),
			Device:      g.Origin.Device.Name,
			Added:       stampOf(g.Origin.Device.Added, now),
			PasskeyOnly: g.Origin.PasskeyOnly,
			Addr:        g.Origin.Addr,
			Approved:    stampOf(g.Approved, now),
			Refreshed:   stampOf(g.Refreshed, now),
			Expires:     formatTime(g.Expires),
		})
	}
	s.renderPage(w, http.StatusOK, "grants", page, "")
}

// renameAction is the grants form's action value for a rename. Any other value
// revokes, which is what the revoke form has always sent.
const renameAction = "rename"

// serveGrantChange renames or revokes one of the person's grants and returns
// to the list. The form must come from tailgate's own origin, and the grant
// must be one issued to the person submitting it, so neither another site nor
// another tailnet member can change a grant.
func (s *Server) serveGrantChange(w http.ResponseWriter, r *http.Request, identity auth.Identity) {
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
		s.renderError(w, http.StatusForbidden, "Change refused", "The form did not come from this page.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, http.StatusBadRequest, "Invalid form", "tailgate could not read the form.")
		return
	}
	if r.PostForm.Get("action") == renameAction {
		s.serveRename(w, r, identity)
		return
	}
	grant, err := s.tokens.RevokeOwned(identity.Subject, r.PostForm.Get("grant"))
	switch {
	case errors.Is(err, auth.ErrGrantNotFound):
		s.renderError(w, http.StatusNotFound, "Grant not found", "The grant has already expired or been revoked.")
		return
	case err != nil:
		s.logger.Error("grant revoked by its person, but the revocation was not saved", "client_id", logValue(grant.ClientID), "resource", logValue(grant.Resource), "sub", identity.Subject, "err", err)
		s.renderFailure(w, http.StatusInternalServerError, "Revoked, but not saved", "The grant no longer works, but tailgate could not save the revocation.", err)
		return
	}
	s.logger.Info("grant revoked by its person", "client_id", logValue(grant.ClientID), "resource", logValue(grant.Resource), "sub", identity.Subject)
	http.Redirect(w, r, GrantsPath, http.StatusSeeOther)
}

// serveRename sets or clears the name of one of the person's grants.
func (s *Server) serveRename(w http.ResponseWriter, r *http.Request, identity auth.Identity) {
	err := s.tokens.RenameGrant(identity.Subject, r.PostForm.Get("grant"), r.PostForm.Get("name"))
	switch {
	case errors.Is(err, auth.ErrGrantNotFound):
		s.renderError(w, http.StatusNotFound, "Grant not found", "The grant has already expired or been revoked.")
		return
	case errors.Is(err, auth.ErrInvalidGrantName):
		s.renderError(w, http.StatusBadRequest, "Name not saved", fmt.Sprintf("A name is at most %d characters, with no control characters.", auth.MaxGrantNameLength))
		return
	case err != nil:
		s.logger.Error("grant renamed, but the name was not saved", "sub", identity.Subject, "err", logError(err))
		s.renderFailure(w, http.StatusInternalServerError, "Renamed, but not saved", "tailgate shows the new name until it restarts, but could not save it.", err)
		return
	}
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

// stamp is a time shown as how long ago it was, with the exact time kept for
// a tooltip.
type stamp struct {
	Relative string
	Exact    string
}

func stampOf(t, now time.Time) stamp {
	if t.IsZero() {
		return stamp{}
	}
	return stamp{Relative: relativeTime(t, now), Exact: formatTime(t)}
}

// relativeTime is how long before now t was, in the largest whole unit up to
// a month, and the date after that.
func relativeTime(t, now time.Time) string {
	const day = 24 * time.Hour
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return count(int(d/time.Minute), "minute") + " ago"
	case d < day:
		return count(int(d/time.Hour), "hour") + " ago"
	case d < 2*day:
		return "yesterday"
	case d < 30*day:
		return count(int(d/day), "day") + " ago"
	case t.Local().Year() == now.Local().Year():
		return "on " + t.Local().Format("Jan 2")
	default:
		return "on " + t.Local().Format("Jan 2, 2006")
	}
}

func count(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}
