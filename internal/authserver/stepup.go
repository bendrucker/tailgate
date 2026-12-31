package authserver

import (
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
	Options json.RawMessage
	cer     ceremony
}

// Registration is a passkey an admin creates for a user at the admin page.
// Options is the publicKey argument to navigator.credentials.create, as JSON.
type Registration struct {
	Options json.RawMessage
	cer     ceremony
}

// configured is the consent.people entry with login under the passkey profile.
// ok is false under the passkey profile when no one has that login, and true
// with a zero identity under the tailnet profile.
func (s *Server) configured(login string) (person auth.Identity, ok bool) {
	if p, isPasskey := s.profile.(passkeyProfile); isPasskey {
		return p.byEmail(login)
	}
	return auth.Identity{}, true
}

// subjectOf is the subject identity's passkeys are kept under. Under the
// passkey profile that is the configured person with identity's login, whose
// ID can differ from the tailnet's.
func (s *Server) subjectOf(identity auth.Identity) auth.Identity {
	if person, ok := s.configured(identity.Email); ok && person.Subject != "" {
		return person
	}
	return identity
}

// BeginStepUp starts a passkey check for identity against the passkeys they
// already hold.
func (s *Server) BeginStepUp(identity auth.Identity) (StepUp, error) {
	person := s.subjectOf(identity)
	if len(s.tokens.Passkeys(person.Subject)) == 0 {
		return StepUp{}, ErrNoPasskey
	}
	cer, options := s.passkeys.stepUp(person)
	encoded, err := json.Marshal(options)
	return StepUp{Options: encoded, cer: cer}, err
}

// onPage binds cer to the admin page at origin, which must be on tailgate's
// own host to share its relying party ID.
func (s *Server) onPage(cer ceremony, origin string) (ceremony, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() != s.passkeys.rp.id {
		return cer, fmt.Errorf("authserver: origin %q is not on tailgate's host", origin)
	}
	cer.origin = origin
	return cer, nil
}

// finishStepUp verifies the credential the page at origin posted for step.
func (s *Server) finishStepUp(step StepUp, origin, posted string) error {
	cer, err := s.onPage(step.cer, origin)
	if err != nil {
		return err
	}
	_, err = s.passkeys.finish(cer, posted)
	return err
}

// BeginRegistration verifies the admin's step-up and then starts creating a
// passkey for user, beside the passkeys they hold or in place of them when
// replace is set. Under the passkey profile, user must be one of
// consent.people.
func (s *Server) BeginRegistration(step StepUp, origin, posted string, user auth.Identity, replace bool) (Registration, error) {
	person, ok := s.configured(user.Email)
	if !ok || (person.Subject != "" && person.Subject != user.Subject) {
		return Registration{}, fmt.Errorf("authserver: %s is not in consent.people", user.Email)
	}
	if person.Subject != "" {
		user = person
	}
	if user.Subject == "" || user.Email == "" {
		return Registration{}, errors.New("authserver: a passkey needs a user with a subject and a login")
	}
	if err := s.finishStepUp(step, origin, posted); err != nil {
		return Registration{}, err
	}
	cer, options := s.passkeys.enrollment(user, replace)
	encoded, err := json.Marshal(options)
	return Registration{Options: encoded, cer: cer}, err
}

// FinishRegistration enrolls the passkey the page at origin created for reg.
func (s *Server) FinishRegistration(reg Registration, origin, posted string) error {
	cer, err := s.onPage(reg.cer, origin)
	if err != nil {
		return err
	}
	_, err = s.passkeys.finish(cer, posted)
	return err
}
