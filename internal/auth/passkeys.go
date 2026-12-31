package auth

import (
	"bytes"
	"errors"
	"slices"
	"sync"
)

// maxPasskeyPeople bounds how many people can hold an enrolled passkey. Each
// enrollment takes a tailnet identity and a completed WebAuthn ceremony, so
// the bound only stops a runaway, never a person.
const maxPasskeyPeople = 1024

// maxPasskeysPerPerson bounds one person's passkeys. Each takes an enrollment
// code the operator created, so the bound only stops a runaway.
const maxPasskeysPerPerson = 16

var (
	// ErrPasskeyEnrolled refuses an enrollment for a person who already has a
	// passkey. Only the first passkey is enrolled without proof of an
	// existing one.
	ErrPasskeyEnrolled = errors.New("auth: a passkey is already enrolled for this person")
	// ErrPasskeyUnknown refuses an update to a passkey that is not enrolled.
	ErrPasskeyUnknown = errors.New("auth: no such passkey is enrolled")
	// ErrPasskeysFull refuses an enrollment past maxPasskeyPeople or
	// maxPasskeysPerPerson.
	ErrPasskeysFull = errors.New("auth: too many passkeys are enrolled")
	// ErrPasskeyDuplicate refuses adding a credential ID already enrolled for
	// the person.
	ErrPasskeyDuplicate = errors.New("auth: this passkey is already enrolled")
	// ErrPasskeyCounter refuses a signature counter that did not advance past
	// the one recorded, as when two answers race or one is replayed.
	ErrPasskeyCounter = errors.New("auth: the passkey's signature counter did not advance")
)

// Passkey is a WebAuthn credential that approves consent. Tokens keeps it
// beside the grants, so it shares the state file's MAC and generation. ID is
// the credential ID the authenticator chose, PublicKey its P-256 key in SEC 1
// uncompressed form, and SignCount the highest signature counter seen.
// BackupEligible is whether the authenticator said at enrollment that the
// passkey can be synced, which WebAuthn requires every later use to repeat.
type Passkey struct {
	ID             []byte
	PublicKey      []byte
	SignCount      uint32
	BackupEligible bool
}

// passkeys is each person's enrolled passkeys, keyed by subject.
type passkeys struct {
	mu     sync.Mutex
	people map[string][]Passkey
}

// Passkeys returns the passkeys enrolled for subject.
func (t *Tokens) Passkeys(subject string) []Passkey {
	t.passkeys.mu.Lock()
	defer t.passkeys.mu.Unlock()
	return slices.Clone(t.passkeys.people[subject])
}

// EnrollPasskey enrolls subject's first passkey. A person who already has
// one gets ErrPasskeyEnrolled, so a program on one of their devices cannot
// add its own key beside theirs.
func (t *Tokens) EnrollPasskey(subject string, p Passkey) error {
	t.passkeys.mu.Lock()
	if len(t.passkeys.people[subject]) > 0 {
		t.passkeys.mu.Unlock()
		return ErrPasskeyEnrolled
	}
	if len(t.passkeys.people) >= maxPasskeyPeople {
		t.passkeys.mu.Unlock()
		return ErrPasskeysFull
	}
	t.passkeys.people[subject] = []Passkey{p}
	t.passkeys.mu.Unlock()
	// As with Issue, a failed write is reported and the passkey stays
	// enrolled in memory. A restart after one forgets this enrollment and
	// keeps the ones the file already held.
	_ = t.persist()
	return nil
}

// AddPasskey enrolls p for subject beside any passkeys they hold, or in place
// of all of them when replace is set. Only an enrollment code the operator
// created, or an admin who signed with their own passkey, leads here, which
// is what lets it skip the first-only rule EnrollPasskey keeps.
func (t *Tokens) AddPasskey(subject string, p Passkey, replace bool) error {
	t.passkeys.mu.Lock()
	enrolled := t.passkeys.people[subject]
	switch {
	case len(enrolled) == 0 && len(t.passkeys.people) >= maxPasskeyPeople:
		t.passkeys.mu.Unlock()
		return ErrPasskeysFull
	case replace:
		enrolled = nil
	case slices.ContainsFunc(enrolled, func(e Passkey) bool { return bytes.Equal(e.ID, p.ID) }):
		t.passkeys.mu.Unlock()
		return ErrPasskeyDuplicate
	case len(enrolled) >= maxPasskeysPerPerson:
		t.passkeys.mu.Unlock()
		return ErrPasskeysFull
	}
	t.passkeys.people[subject] = append(slices.Clone(enrolled), p)
	t.passkeys.mu.Unlock()
	_ = t.persist()
	return nil
}

// UpdatePasskey records the signature counter of the passkey with p's ID. The
// key itself never changes once enrolled. A counter at or below the recorded
// one is refused, checked against the record rather than the copy the
// signature was verified against. Synced passkeys report zero every time,
// which says nothing either way.
func (t *Tokens) UpdatePasskey(subject string, p Passkey) error {
	t.passkeys.mu.Lock()
	enrolled := t.passkeys.people[subject]
	i := slices.IndexFunc(enrolled, func(e Passkey) bool { return bytes.Equal(e.ID, p.ID) })
	if i < 0 {
		t.passkeys.mu.Unlock()
		return ErrPasskeyUnknown
	}
	if recorded := enrolled[i].SignCount; (p.SignCount != 0 || recorded != 0) && p.SignCount <= recorded {
		t.passkeys.mu.Unlock()
		return ErrPasskeyCounter
	}
	enrolled[i].SignCount = p.SignCount
	t.passkeys.mu.Unlock()
	_ = t.persist()
	return nil
}
