package authserver

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/bendrucker/tailgate/internal/auth"
)

// ErrNoPasskey is returned when a step-up is asked of someone who holds no
// passkey, which only `tailgate enroll` can give them.
var ErrNoPasskey = errors.New("you hold no tailgate passkey: enroll one with tailgate enroll first")

// StepUp is a passkey check that an admin page asks of the person already
// using it, before an action the tailnet login alone doesn't cover. Options is
// the publicKey argument to navigator.credentials.get, as JSON.
type StepUp struct {
	Options   json.RawMessage
	subject   string
	challenge []byte
}

// subjectOf is the subject identity's passkeys are kept under. Under the
// passkey profile that is the configured person with identity's login, whose
// ID can differ from the tailnet's.
func (s *Server) subjectOf(identity auth.Identity) string {
	if s.passkeyProfile() {
		if person, ok := s.personByEmail(identity.Email); ok {
			return person.Subject
		}
	}
	return identity.Subject
}

// BeginStepUp starts a passkey check for identity against the passkeys they
// already hold.
func (s *Server) BeginStepUp(identity auth.Identity) (StepUp, error) {
	subject := s.subjectOf(identity)
	enrolled := s.tokens.Passkeys(subject)
	if len(enrolled) == 0 {
		return StepUp{}, ErrNoPasskey
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	allow := make([]map[string]string, len(enrolled))
	for i, p := range enrolled {
		allow[i] = map[string]string{"type": "public-key", "id": b64.EncodeToString(p.ID)}
	}
	options, err := json.Marshal(map[string]any{
		"challenge":        b64.EncodeToString(challenge),
		"rpId":             s.rp.id,
		"allowCredentials": allow,
		"userVerification": "required",
		"timeout":          passkeyTimeout.Milliseconds(),
	})
	return StepUp{Options: options, subject: subject, challenge: challenge}, err
}

// FinishStepUp verifies the credential the page posted for step. The ceremony
// must have run at origin, the admin page's own, which shares tailgate's host
// and so its relying party ID.
func (s *Server) FinishStepUp(step StepUp, origin, posted string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() != s.rp.id {
		return fmt.Errorf("authserver: step-up origin %q is not on tailgate's host", origin)
	}
	rp := relyingParty{origin: origin, id: s.rp.id}
	passkey, err := rp.verifyAssertion(step.challenge, posted, userHandle(auth.Identity{Subject: step.subject}), s.tokens.Passkeys(step.subject))
	if err != nil {
		return err
	}
	return s.tokens.UpdatePasskey(step.subject, passkey)
}
