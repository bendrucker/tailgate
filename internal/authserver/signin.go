package authserver

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Under the passkey profile the connection identifies nobody. A person signs
// in with their passkey before tailgate fetches a client's metadata document
// or anything else on their behalf. The sign-in requests any discoverable
// passkey for tailgate's origin, and the passkey's user handle says whose it
// is. The page itself names nobody. A session admits a person to that fetch
// and to the pages listing their own grants. Every approval is still signed
// with the passkey over its own challenge.

const (
	// SignInPath is where the sign-in page posts its passkey assertion.
	SignInPath = "/signin"

	// sessionCookie is __Host- prefixed. A browser accepts it only from
	// tailgate's own origin over HTTPS, with no Domain and Path=/.
	sessionCookie = "__Host-tailgate-session"
	// sessionTTL is how long a sign-in lasts.
	sessionTTL = 12 * time.Hour

	maxSessions           = 1024
	maxSessionsPerSubject = 8
)

// errSignIn is a request under the passkey profile with no live session.
var errSignIn = errors.New("sign in with your passkey first")

// session is a signed-in person, stored under the cookie's value.
type session struct {
	subject string
}

// signInPage runs the passkey sign-in.
type signInPage struct {
	Ceremony string
	Script   template.JS
}

// sessionIdentity resolves the session cookie on r to the person who signed
// in.
func (s *Server) sessionIdentity(r *http.Request) (auth.Identity, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return auth.Identity{}, errSignIn
	}
	current, ok := s.sessions.peek(cookie.Value)
	if !ok {
		return auth.Identity{}, errSignIn
	}
	person, ok := s.personBySubject(current.subject)
	if !ok {
		return auth.Identity{}, errSignIn
	}
	return person, nil
}

func (s *Server) personBySubject(subject string) (auth.Identity, bool) {
	for _, p := range s.people {
		if p.Subject == subject {
			return p, true
		}
	}
	return auth.Identity{}, false
}

// renderSignIn answers a request that needs a session with the sign-in page,
// which reloads the same URL once the person has signed in.
func (s *Server) renderSignIn(w http.ResponseWriter) {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	request, ok := s.signIns.put(challenge)
	if !ok {
		s.renderError(w, http.StatusServiceUnavailable, "Too many sign-ins", "Too many sign-ins are waiting on a passkey. Try again in a few minutes.")
		return
	}
	ceremony, err := json.Marshal(map[string]any{
		"request": request,
		"publicKey": map[string]any{
			"challenge":        b64.EncodeToString(challenge),
			"rpId":             s.rp.id,
			"allowCredentials": []any{},
			"userVerification": "required",
			"timeout":          passkeyTimeout.Milliseconds(),
		},
	})
	if err != nil {
		s.renderFailure(w, http.StatusInternalServerError, "Sign-in unavailable", "tailgate could not start the passkey check.", err)
		return
	}
	page := signInPage{Ceremony: string(ceremony), Script: template.JS(signInScript)} //nolint:gosec // The embedded script is a build-time constant, pinned by its CSP hash.
	s.renderPage(w, http.StatusOK, "signin", page, "script-src "+signInScriptPolicy+"; connect-src 'self'")
}

// serveSignIn verifies a sign-in assertion and starts a session for the
// person whose passkey signed it.
func (s *Server) serveSignIn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(s.people) == 0 {
		http.NotFound(w, r)
		return
	}
	// A sign-in posted from another site would sign the person's browser in
	// with a passkey of that site's choosing.
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != s.origin {
		jsonError(w, http.StatusForbidden, "The sign-in did not come from tailgate's own page.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		jsonError(w, http.StatusBadRequest, "tailgate could not read the form.")
		return
	}
	challenge, ok := s.signIns.take(r.PostForm.Get("request"))
	if !ok {
		jsonError(w, http.StatusBadRequest, "This sign-in expired. Reload the page to start again.")
		return
	}
	person, err := s.verifySignIn(challenge, r.PostForm.Get("credential"))
	if err != nil {
		s.logger.Warn("refusing a sign-in", "err", logError(err))
		jsonError(w, http.StatusForbidden, "tailgate does not know this passkey. Ask whoever runs tailgate for an enrollment link.")
		return
	}
	handle, ok := s.sessions.putWithin(session{subject: person.Subject}, maxSessionsPerSubject, func(other session) bool { return other.subject == person.Subject })
	if !ok {
		jsonError(w, http.StatusServiceUnavailable, "Too many people are signed in. Try again later.")
		return
	}
	s.logger.Info("signed in", "sub", person.Subject, "email", person.Email)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    handle,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		Secure:   true,
		HttpOnly: true,
		// Lax, since the client sends the browser to /authorize with a
		// cross-site navigation, which a Strict cookie would not ride.
		SameSite: http.SameSiteLaxMode,
	})
	noStore(w.Header())
	w.WriteHeader(http.StatusNoContent)
}

// verifySignIn finds the person whose passkey answered the sign-in by its user
// handle, then verifies the assertion against that person's passkeys alone.
func (s *Server) verifySignIn(challenge []byte, posted string) (auth.Identity, error) {
	response, _, _, err := decodeResponse(posted)
	if err != nil {
		return auth.Identity{}, err
	}
	handle, err := b64.DecodeString(response.Response.UserHandle)
	if err != nil || len(handle) == 0 {
		return auth.Identity{}, errors.New("the passkey named no user")
	}
	for _, person := range s.people {
		if !bytes.Equal(userHandle(person), handle) {
			continue
		}
		passkey, err := s.rp.verifyAssertion(challenge, posted, handle, s.tokens.Passkeys(person.Subject))
		if err != nil {
			return auth.Identity{}, err
		}
		if err := s.tokens.UpdatePasskey(person.Subject, passkey); err != nil {
			return auth.Identity{}, err
		}
		return person, nil
	}
	return auth.Identity{}, errors.New("the passkey's user is nobody configured")
}

func jsonError(w http.ResponseWriter, status int, message string) {
	writeEnrollJSON(w, status, map[string]string{"error": message})
}
