package authserver

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strconv"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/cimd"
)

// tokenResponse is the RFC 6749 section 5.1 success body.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

// serveToken redeems an authorization code or a refresh token. Every client
// is public, so a request that offers client authentication is refused: a
// client that believes it has a secret with tailgate is misconfigured, and
// accepting the request would hide that.
func (s *Server) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.writeOAuthError(w, "invalid_request", "the request body is not a form")
		return
	}
	form, repeated := tokenParams(r.PostForm)
	if repeated != "" {
		s.writeOAuthError(w, "invalid_request", "the request repeats the "+repeated+" parameter")
		return
	}
	if _, _, ok := r.BasicAuth(); ok {
		// OAuth 2.1 section 3.2.4 has a client that authenticated in the
		// Authorization header told so with a 401 naming the same scheme.
		w.Header().Set("WWW-Authenticate", `Basic realm="tailgate"`)
		s.writeOAuthStatus(w, http.StatusUnauthorized, "invalid_client", "clients are public and no client authentication is accepted")
		return
	}
	if form.Has("client_secret") {
		s.writeOAuthError(w, "invalid_client", "clients are public and no client authentication is accepted")
		return
	}
	clientID := form.Get("client_id")
	if _, err := cimd.ParseClientID(clientID); err != nil {
		s.writeOAuthError(w, "invalid_client", "client_id must be a client metadata document URL")
		return
	}

	switch form.Get("grant_type") {
	case "authorization_code":
		s.redeemCode(w, form, clientID)
	case "refresh_token":
		s.refresh(w, r, form, clientID)
	default:
		s.writeOAuthError(w, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
}

// tokenParameters are the parameters the token endpoint reads.
var tokenParameters = []string{"grant_type", "client_id", "client_secret", "code", "code_verifier", "redirect_uri", "refresh_token", "resource"}

// tokenParams is form as OAuth 2.1 section 3.2 has the token endpoint read it.
// A parameter sent without a value is omitted, and one sent twice is named in
// repeated for the caller to refuse, since the two halves of a request that
// disagree have no right reading. A parameter tailgate does not read is left
// alone.
func tokenParams(form url.Values) (params url.Values, repeated string) {
	params = maps.Clone(form)
	for _, name := range tokenParameters {
		switch values := params[name]; {
		case len(values) > 1:
			return nil, name
		case len(values) == 1 && values[0] == "":
			params.Del(name)
		}
	}
	return params, ""
}

// refusal is an OAuth error the token endpoint raises for a request's own
// parameters.
type refusal struct {
	code        string
	description string
}

func (r *refusal) Error() string { return r.code + ": " + r.description }

// check reports why a token request may not redeem the code, or nil when it is
// from the client the code was issued to and proves it with the verifier.
//
// An OAuth 2.1 client sends no redirect_uri here, since the verifier already
// does what repeating it was for (section 10.2). One that is sent must match.
func (c authorizationCode) check(form url.Values, clientID string) *refusal {
	switch {
	case c.grant.ClientID != clientID:
		return &refusal{"invalid_grant", "the authorization code was issued to another client"}
	case form.Has("redirect_uri") && form.Get("redirect_uri") != c.redirectURI:
		return &refusal{"invalid_grant", "redirect_uri does not match the authorization request"}
	case !verifyPKCE(c.challenge, form.Get("code_verifier")):
		return &refusal{"invalid_grant", "code_verifier does not match the code_challenge"}
	case form.Has("resource") && form.Get("resource") != c.grant.Resource:
		return &refusal{"invalid_target", "resource does not match the authorization request"}
	}
	return nil
}

// redeemCode exchanges a code for tokens. A second request that could have
// redeemed the code revokes what the first redemption issued, per OAuth 2.1
// section 7.5.3: two parties hold the code and its verifier, and the tokens
// went to whichever came first. A replay without the verifier revokes nothing.
// A code travels through the browser, and anyone who read one there could
// otherwise end the grant.
func (s *Server) redeemCode(w http.ResponseWriter, form url.Values, clientID string) {
	code := form.Get("code")
	// A replay has to find either the code or the record of its redemption,
	// so nothing may look between the code being taken and that record
	// being written.
	s.redeeming.Lock()
	defer s.redeeming.Unlock()
	entry, ok := s.codes.take(code)
	if !ok {
		if prior, replayed := s.redeemed.peek(code); replayed {
			s.replayed(code, prior, form, clientID)
		}
		s.writeOAuthError(w, "invalid_grant", "the authorization code is unknown, expired, or already redeemed")
		return
	}
	if refused := entry.check(form, clientID); refused != nil {
		s.writeOAuthError(w, refused.code, refused.description)
		return
	}

	issued, err := s.tokens.Issue(entry.grant)
	if err != nil {
		s.writeOAuthError(w, "invalid_grant", "the authorization code is unknown, expired, or already redeemed")
		return
	}
	if !s.redeemed.set(code, redeemedCode{authorizationCode: entry, grantID: issued.GrantID()}) {
		s.logger.Warn("redeemed code table is full, so a replay of this code cannot revoke its tokens", "client_id", logValue(clientID))
	}
	s.logger.Info("issued tokens", "client_id", logValue(clientID), "sub", entry.grant.Identity.Subject, "resource", logValue(entry.grant.Resource))
	if entry.replaces != "" {
		s.replaceGrant(entry)
	}
	s.writeTokens(w, issued)
}

// replayed answers a second presentation of a redeemed code.
func (s *Server) replayed(code string, prior redeemedCode, form url.Values, clientID string) {
	if refused := prior.check(form, clientID); refused != nil {
		s.logger.Warn("authorization code replayed by a request that could not redeem it, keeping its tokens", "client_id", logValue(clientID), "err", refused.description)
		return
	}
	s.redeemed.take(code)
	s.logger.Warn("authorization code replayed, revoking the tokens it issued", "client_id", logValue(clientID))
	if err := s.tokens.RevokeGrant(prior.grantID); err != nil {
		s.logger.Error("revocation of a replayed code's tokens was not saved", "client_id", logValue(clientID), "err", err)
	}
}

// replaceGrant revokes the grant the person chose to replace on the consent
// page. It waits for the redemption so a client that never redeems its code
// leaves the earlier grant working. The new pair is already issued, so a
// revocation that fails to save is logged rather than refused: it holds in
// memory, and the failed write removed the file a restart would read.
func (s *Server) replaceGrant(entry authorizationCode) {
	attrs := []any{"client_id", logValue(entry.grant.ClientID), "sub", entry.grant.Identity.Subject, "resource", logValue(entry.grant.Resource)}
	if err := s.tokens.RevokeGrant(entry.replaces); err != nil {
		s.logger.Error("replaced grant revoked, but the revocation was not saved", append(attrs, "err", err)...)
		return
	}
	s.logger.Info("replaced grant revoked", attrs...)
}

// refresh rotates a refresh token. The token is single use, and it is consumed
// only once the request's resource is accepted, so a client that mistyped it
// keeps its token and can retry. tailgate has no scopes, so a scope parameter
// is ignored, as RFC 6749 section 3.3 allows. A token presented again after
// rotation, or by another client, has leaked, and redeeming it revokes every
// token its grant produced.
//
// The membership lookup runs before Refresh, whose check holds the token table
// locked.
func (s *Server) refresh(w http.ResponseWriter, r *http.Request, form url.Values, clientID string) {
	if grant, ok := s.tokens.PeekRefresh(form.Get("refresh_token"), clientID); ok && !s.checkPresent(w, r, grant) {
		return
	}
	refreshed, err := s.tokens.Refresh(form.Get("refresh_token"), clientID, func(grant auth.Grant) error {
		if form.Has("resource") && form.Get("resource") != grant.Resource {
			return &refusal{code: "invalid_target", description: "resource does not match the grant"}
		}
		return nil
	})
	var refused *refusal
	switch {
	case errors.As(err, &refused):
		s.writeOAuthError(w, refused.code, refused.description)
		return
	case errors.Is(err, auth.ErrRefreshTokenLeaked):
		s.logger.Warn("refresh token leaked, revoking the tokens its grant issued", "client_id", logValue(clientID), "err", logError(err))
	case errors.Is(err, auth.ErrGrantRevoked):
		s.logger.Warn("refusing a refresh that raced its grant's revocation", "client_id", logValue(clientID), "err", logError(err))
	}
	if err != nil {
		s.writeOAuthError(w, "invalid_grant", "the refresh token is unknown, expired, already used, or belongs to another client")
		return
	}
	if refreshed.Untracked {
		s.logger.Warn("consumed refresh token record has no room for this grant, so a reuse of this token cannot revoke it", "client_id", logValue(clientID))
	}
	grant := refreshed.Grant
	s.logger.Info("refreshed tokens", "client_id", logValue(clientID), "sub", grant.Identity.Subject, "resource", logValue(grant.Resource))
	s.writeTokens(w, refreshed.Issued)
}

// checkPresent reports whether the person who approved grant is still there,
// and answers the request when they are not. Absence ends the grant. A failed
// lookup leaves it and its token in place for a retry.
func (s *Server) checkPresent(w http.ResponseWriter, r *http.Request, grant auth.Grant) bool {
	attrs := []any{"client_id", logValue(grant.ClientID), "sub", grant.Identity.Subject, "resource", logValue(grant.Resource)}
	present, err := s.profile.present(r.Context(), grant.Identity.Subject)
	switch {
	case err != nil:
		s.logger.Error("refusing a refresh, since tailnet membership could not be checked", append(attrs, "err", logError(err))...)
		w.Header().Set("Retry-After", "30")
		s.writeOAuthStatus(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the grant could not be checked, so try again shortly")
		return false
	case !present:
		s.logger.Warn("ending a grant, since the person who approved it is no longer on the tailnet", attrs...)
		if err := s.tokens.RevokeGrant(grant.ID()); err != nil {
			s.logger.Error("grant ended, but the revocation was not saved", append(attrs, "err", err)...)
		}
		s.writeOAuthError(w, "invalid_grant", "the person who approved this client is no longer on the tailnet")
		return false
	}
	return true
}

func (s *Server) writeTokens(w http.ResponseWriter, issued auth.Issued) {
	payload, err := json.Marshal(tokenResponse{ //nolint:gosec // The token endpoint's response is the token.
		AccessToken:  issued.AccessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(issued.ExpiresIn.Seconds()),
		RefreshToken: issued.RefreshToken,
	})
	if err != nil {
		s.logger.Error("encoding token response", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	noStore(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.Write(payload)
}
