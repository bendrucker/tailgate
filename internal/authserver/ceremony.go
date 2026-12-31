package authserver

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Every passkey prompt tailgate shows is a WebAuthn registration or
// authentication ceremony, for one of four purposes: an approval signed with a
// passkey the person holds, the first-use enrollment that replaces it when
// node.state_dir is unset, a sign-in under the passkey profile, and an
// enrollment with a code the operator created. ceremonies
// starts each one with a fresh challenge and the options the page passes to
// navigator.credentials, and finishes it by verifying the browser's answer
// and recording the passkey it used or created.
//
// A first-use enrollment is trusted on first use, since nothing exists yet to
// prove it against. It is refused for a person who already has a passkey.

type ceremonyKind uint8

const (
	ceremonyApprove ceremonyKind = iota
	ceremonyFirstUse
	ceremonySignIn
	ceremonyEnroll
	ceremonyStepUp
)

// ceremony is tailgate's half of a passkey prompt, held until the browser
// answers it.
type ceremony struct {
	kind      ceremonyKind
	challenge []byte
	// person is who the ceremony is for, unknown until the answer under
	// sign-in.
	person auth.Identity
	// people are who a sign-in may name.
	people []auth.Identity
	// replace makes an enrollment take the place of the person's passkeys.
	replace bool
	// origin is the admin page the ceremony ran on, or empty for tailgate's
	// own origin.
	origin string
}

// registers reports whether the ceremony creates a passkey.
func (c ceremony) registers() bool {
	return c.kind == ceremonyFirstUse || c.kind == ceremonyEnroll
}

// ceremonies runs passkey ceremonies for tailgate's relying party against the
// passkeys tokens holds.
type ceremonies struct {
	rp     relyingParty
	tokens *auth.Tokens
}

// approval starts the ceremony that signs person's approval, or creates their
// first passkey when they hold none.
func (c ceremonies) approval(person auth.Identity) (ceremony, map[string]any) {
	enrolled := c.tokens.Passkeys(person.Subject)
	if len(enrolled) == 0 {
		return c.registration(ceremony{kind: ceremonyFirstUse, person: person}, nil)
	}
	return c.authentication(ceremony{kind: ceremonyApprove, person: person}, enrolled)
}

// signIn starts a ceremony that any of people can answer with a discoverable
// passkey.
func (c ceremonies) signIn(people []auth.Identity) (ceremony, map[string]any) {
	return c.authentication(ceremony{kind: ceremonySignIn, people: people}, nil)
}

// enrollment starts the ceremony that creates a passkey for person beside their
// other passkeys, or in place of them with replace.
func (c ceremonies) enrollment(person auth.Identity, replace bool) (ceremony, map[string]any) {
	var exclude []auth.Passkey
	if !replace {
		exclude = c.tokens.Passkeys(person.Subject)
	}
	return c.registration(ceremony{kind: ceremonyEnroll, person: person, replace: replace}, exclude)
}

// stepUp starts the ceremony an admin page asks of person, signed with a
// passkey they already hold.
func (c ceremonies) stepUp(person auth.Identity) (ceremony, map[string]any) {
	return c.authentication(ceremony{kind: ceremonyStepUp, person: person}, c.tokens.Passkeys(person.Subject))
}

// finish verifies the browser's answer to cer and records the passkey it used
// or created, returning the person it proved. Any error means nothing was
// proven.
func (c ceremonies) finish(cer ceremony, posted string) (auth.Identity, error) {
	switch cer.kind {
	case ceremonyFirstUse, ceremonyEnroll:
		passkey, err := c.party(cer).verifyRegistration(cer.challenge, posted)
		if err != nil {
			return auth.Identity{}, err
		}
		if cer.kind == ceremonyFirstUse {
			err = c.tokens.EnrollPasskey(cer.person.Subject, passkey)
		} else {
			err = c.tokens.AddPasskey(cer.person.Subject, passkey, cer.replace)
		}
		return cer.person, err
	case ceremonySignIn:
		person, err := signer(cer.people, posted)
		if err != nil {
			return auth.Identity{}, err
		}
		return person, c.verify(cer, person, posted)
	case ceremonyApprove, ceremonyStepUp:
		return cer.person, c.verify(cer, cer.person, posted)
	}
	return auth.Identity{}, fmt.Errorf("unknown passkey ceremony %d", cer.kind)
}

// verify checks an assertion against person's passkeys and records the
// counter of the one that signed it.
func (c ceremonies) verify(cer ceremony, person auth.Identity, posted string) error {
	passkey, err := c.party(cer).verifyAssertion(cer.challenge, posted, userHandle(person), c.tokens.Passkeys(person.Subject))
	if err != nil {
		return err
	}
	return c.tokens.UpdatePasskey(person.Subject, passkey)
}

// party is the relying party cer is verified as: tailgate's own, or the admin
// page's origin under tailgate's relying party ID.
func (c ceremonies) party(cer ceremony) relyingParty {
	if cer.origin == "" {
		return c.rp
	}
	return relyingParty{origin: cer.origin, id: c.rp.id}
}

// signer is the one of people named by the user handle in a sign-in answer.
func signer(people []auth.Identity, posted string) (auth.Identity, error) {
	response, _, _, err := decodeResponse(posted)
	if err != nil {
		return auth.Identity{}, err
	}
	handle, err := b64.DecodeString(response.Response.UserHandle)
	if err != nil || len(handle) == 0 {
		return auth.Identity{}, errors.New("the passkey named no user")
	}
	for _, person := range people {
		if bytes.Equal(userHandle(person), handle) {
			return person, nil
		}
	}
	return auth.Identity{}, errors.New("the passkey's user is nobody configured")
}

// authentication fills in cer's challenge and the options for an
// authentication ceremony limited to allow, or open to any discoverable passkey when allow is empty.
func (c ceremonies) authentication(cer ceremony, allow []auth.Passkey) (ceremony, map[string]any) {
	cer.challenge = newChallenge()
	return cer, map[string]any{
		"challenge":        b64.EncodeToString(cer.challenge),
		"rpId":             c.rp.id,
		"allowCredentials": descriptors(allow),
		"userVerification": "required",
		"timeout":          passkeyTimeout.Milliseconds(),
	}
}

// registration fills in cer's challenge and the options for a registration
// ceremony for cer.person, excluding the passkeys in exclude so an authenticator already
// enrolled is not enrolled twice. The passkey must be discoverable, so a
// later sign-in can find it without tailgate naming the person first.
func (c ceremonies) registration(cer ceremony, exclude []auth.Passkey) (ceremony, map[string]any) {
	cer.challenge = newChallenge()
	options := map[string]any{
		"challenge": b64.EncodeToString(cer.challenge),
		"rp":        map[string]string{"id": c.rp.id, "name": "tailgate"},
		"user": map[string]string{
			"id":          b64.EncodeToString(userHandle(cer.person)),
			"name":        cer.person.Email,
			"displayName": displayName(cer.person),
		},
		"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": coseES256}},
		"authenticatorSelection": map[string]any{
			"residentKey":        "required",
			"requireResidentKey": true,
			"userVerification":   "required",
		},
		"attestation": "none",
		"timeout":     passkeyTimeout.Milliseconds(),
	}
	if len(exclude) > 0 {
		options["excludeCredentials"] = descriptors(exclude)
	}
	return cer, options
}

func descriptors(passkeys []auth.Passkey) []map[string]string {
	list := make([]map[string]string, len(passkeys))
	for i, p := range passkeys {
		list[i] = map[string]string{"type": "public-key", "id": b64.EncodeToString(p.ID)}
	}
	return list
}

func newChallenge() []byte {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	return challenge
}

// userHandle names the person to the authenticator by a digest of the
// subject, so the authenticator stores no tailnet ID.
func userHandle(identity auth.Identity) []byte {
	sum := sha256.Sum256([]byte(identity.Subject))
	return sum[:]
}
