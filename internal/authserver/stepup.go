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

// pageParty is the relying party for a ceremony at origin, an admin page on
// tailgate's own host, which shares tailgate's relying party ID.
func (s *Server) pageParty(origin string) (relyingParty, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() != s.rp.id {
		return relyingParty{}, fmt.Errorf("authserver: origin %q is not on tailgate's host", origin)
	}
	return relyingParty{origin: origin, id: s.rp.id}, nil
}

// finishStepUp verifies the credential the page at origin posted for step.
func (s *Server) finishStepUp(step StepUp, origin, posted string) error {
	rp, err := s.pageParty(origin)
	if err != nil {
		return err
	}
	passkey, err := rp.verifyAssertion(step.challenge, posted, userHandle(auth.Identity{Subject: step.subject}), s.tokens.Passkeys(step.subject))
	if err != nil {
		return err
	}
	return s.tokens.UpdatePasskey(step.subject, passkey)
}

// Registration is a passkey an admin creates for a user at the admin page.
// Options is the publicKey argument to navigator.credentials.create, as JSON.
type Registration struct {
	Options   json.RawMessage
	user      auth.Identity
	replace   bool
	challenge []byte
}

// BeginRegistration verifies the admin's step-up and then starts creating a
// passkey for user, beside the passkeys they hold or in place of them when
// replace is set. Under the passkey profile, user must be one of
// consent.people.
func (s *Server) BeginRegistration(step StepUp, origin, posted string, user auth.Identity, replace bool) (Registration, error) {
	if s.passkeyProfile() {
		person, ok := s.personByEmail(user.Email)
		if !ok || person.Subject != user.Subject {
			return Registration{}, fmt.Errorf("authserver: %s is not in consent.people", user.Email)
		}
		user = person
	}
	if user.Subject == "" || user.Email == "" {
		return Registration{}, errors.New("authserver: a passkey needs a user with a subject and a login")
	}
	if err := s.finishStepUp(step, origin, posted); err != nil {
		return Registration{}, err
	}
	challenge := make([]byte, 32)
	rand.Read(challenge)
	var exclude []auth.Passkey
	if !replace {
		exclude = s.tokens.Passkeys(user.Subject)
	}
	options, err := json.Marshal(s.creationOptions(user, challenge, exclude))
	return Registration{Options: options, user: user, replace: replace, challenge: challenge}, err
}

// FinishRegistration enrolls the passkey the page at origin created for reg.
func (s *Server) FinishRegistration(reg Registration, origin, posted string) error {
	rp, err := s.pageParty(origin)
	if err != nil {
		return err
	}
	passkey, err := rp.verifyEnrollment(reg.challenge, posted)
	if err != nil {
		return err
	}
	return s.tokens.AddPasskey(reg.user.Subject, passkey, reg.replace)
}
