package authserver

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// EnrollPath serves the page that redeems an enrollment code.
const EnrollPath = "/enroll"

const (
	// enrollmentTTL is how long an enrollment code stays redeemable. The
	// operator hands it to the person directly, so minutes are enough.
	enrollmentTTL = 15 * time.Minute
	// maxEnrollments bounds the live codes. Only the operator creates them.
	maxEnrollments = 64
)

// enrollment is a code the operator created for the person whose tailnet
// login name is email. With replace, the passkey it enrolls takes the place
// of every passkey the person holds, for a lost device or a lost record.
type enrollment struct {
	email   string
	replace bool
}

// enrollCeremony is a creation ceremony an enroll page started with a code,
// bound to the person who started it and to the code's digest.
type enrollCeremony struct {
	subject   string
	code      string
	challenge []byte
}

// CreateEnrollment creates a single-use enrollment code for the person whose
// tailnet login name is email and returns the link that redeems it. The code
// rides in the fragment, which browsers never send, so it stays out of every
// request log on the way.
func (s *Server) CreateEnrollment(email string, replace bool) (string, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return "", errors.New("authserver: an enrollment needs the person's login")
	}
	if _, ok := s.personByEmail(email); s.passkeyProfile() && !ok {
		return "", fmt.Errorf("authserver: %s is not in consent.people", email)
	}
	code, ok := s.enrollments.put(enrollment{email: email, replace: replace})
	if !ok {
		return "", errors.New("authserver: too many enrollment codes are waiting to be redeemed")
	}
	s.logger.Warn("enrollment code created", "email", email, "replace", replace, "expires_in", enrollmentTTL)
	return s.origin + EnrollPath + "#" + code, nil
}

// serveEnroll renders the enroll page on GET. On POST, a form with a code and
// no credential starts the creation ceremony and answers its options as JSON,
// and one that also carries the credential finishes it.
func (s *Server) serveEnroll(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// Under the passkey profile the person is the one the code was
		// created for, and the code is in the fragment only the page reads.
		if s.passkeyProfile() {
			s.renderEnroll(w, enrollPage{})
			return
		}
		identity, err := s.requester(r)
		if errors.Is(err, errNoPeer) {
			s.renderNotOnTailnet(w)
			return
		}
		if err != nil {
			s.renderFailure(w, http.StatusForbidden, "Not identified", "tailgate could not tell who is asking.", err)
			return
		}
		s.renderEnroll(w, enrollPage{Person: identity.Email, PersonName: displayName(identity)})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			enrollError(w, http.StatusBadRequest, "tailgate could not read the form.")
			return
		}
		identity, err := s.enrollee(r)
		if err != nil {
			enrollError(w, http.StatusForbidden, err.Error())
			return
		}
		if r.PostForm.Get("credential") == "" {
			s.beginEnrollment(w, identity, r.PostForm.Get("code"))
			return
		}
		s.finishEnrollment(w, identity, r.PostForm.Get("code"), r.PostForm.Get("request"), r.PostForm.Get("credential"))
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// enrollee is the person an enrollment is for. Under the tailnet profile that
// is the tailnet peer, whom the code must name. Under the passkey profile it is
// whoever the code names, since the code is the only proof there is.
func (s *Server) enrollee(r *http.Request) (auth.Identity, error) {
	if !s.passkeyProfile() {
		identity, err := s.requester(r)
		if errors.Is(err, errNoPeer) {
			return auth.Identity{}, refusalError("Open this page from a device on the tailnet.")
		}
		return identity, err
	}
	e, ok := s.enrollments.peek(r.PostForm.Get("code"))
	if !ok {
		return auth.Identity{}, errEnrollmentSpent
	}
	person, ok := s.personByEmail(e.email)
	if !ok {
		return auth.Identity{}, errEnrollmentSpent
	}
	return person, nil
}

// errEnrollmentSpent is an enrollment code that is unknown, expired, or used.
const errEnrollmentSpent = refusalError("This enrollment link has expired or was already used. Ask for a new one.")

// refusalError is a refusal the enroll page shows the person as it is.
type refusalError string

func (e refusalError) Error() string { return string(e) }

func (s *Server) personByEmail(email string) (auth.Identity, bool) {
	for _, p := range s.people {
		if strings.EqualFold(p.Email, email) {
			return p, true
		}
	}
	return auth.Identity{}, false
}

// beginEnrollment checks the code before any passkey exists, so a mistyped or
// expired one never leaves a passkey on the person's device that tailgate
// does not know.
func (s *Server) beginEnrollment(w http.ResponseWriter, identity auth.Identity, code string) {
	e, ok := s.enrollments.peek(code)
	if !ok {
		enrollError(w, http.StatusBadRequest, "This enrollment link has expired or was already used. Ask for a new one.")
		return
	}
	if !strings.EqualFold(e.email, identity.Email) {
		s.logger.Warn("refusing an enrollment code for someone else", "sub", identity.Subject, "email", identity.Email)
		enrollError(w, http.StatusForbidden, "This enrollment link is for another person. Open it signed in to the tailnet as them.")
		return
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	var exclude []auth.Passkey
	if !e.replace {
		exclude = s.tokens.Passkeys(identity.Subject)
	}
	request, ok := s.ceremonies.put(enrollCeremony{subject: identity.Subject, code: digest(code), challenge: challenge})
	if !ok {
		enrollError(w, http.StatusServiceUnavailable, "Too many enrollments are in progress. Try again in a few minutes.")
		return
	}
	writeEnrollJSON(w, http.StatusOK, map[string]any{"request": request, "replace": e.replace, "publicKey": s.creationOptions(identity, challenge, exclude)})
}

// finishEnrollment redeems the code with the credential the ceremony created.
// The code is taken first, so a ceremony that fails still spends it.
func (s *Server) finishEnrollment(w http.ResponseWriter, identity auth.Identity, code, request, credential string) {
	ceremony, ok := s.ceremonies.take(request)
	if !ok || ceremony.subject != identity.Subject || ceremony.code != digest(code) {
		enrollError(w, http.StatusBadRequest, "This enrollment expired. Reload the page to start again.")
		return
	}
	e, ok := s.enrollments.take(code)
	if !ok || !strings.EqualFold(e.email, identity.Email) {
		enrollError(w, http.StatusBadRequest, "This enrollment link has expired or was already used. Ask for a new one.")
		return
	}
	passkey, err := s.rp.verifyEnrollment(ceremony.challenge, credential)
	if err == nil {
		err = s.tokens.AddPasskey(identity.Subject, passkey, e.replace)
	}
	if err != nil {
		s.logger.Warn("refusing a passkey enrollment", "sub", identity.Subject, "email", identity.Email, "err", logError(err))
		enrollError(w, http.StatusBadRequest, "tailgate could not enroll this passkey, and the link is now used. Ask for a new one.")
		return
	}
	s.logger.Warn("passkey enrolled with a code", "sub", identity.Subject, "email", identity.Email, "replace", e.replace)
	w.WriteHeader(http.StatusNoContent)
}

func enrollError(w http.ResponseWriter, status int, message string) {
	writeEnrollJSON(w, status, map[string]string{"error": message})
}

func writeEnrollJSON(w http.ResponseWriter, status int, body any) {
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	noStore(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(encoded)
}
