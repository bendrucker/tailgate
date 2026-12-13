package authserver

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/bendrucker/tailgate/internal/auth"
)

// Approving a client takes a passkey. The tailnet says which person's
// device a connection came from, but not that the person is the one
// answering: any program on that device can fetch the consent page and post
// the form. A passkey with user verification is only used by a browser, for
// tailgate's own origin, after the person unlocks it, so a signature over the
// pending request's challenge is the person's approval.
//
// A person's first approval enrolls the passkey instead. Nothing exists yet to
// prove it against, so that one ceremony is trusted on first use, and every
// approval after it must be signed by that passkey. A second enrollment is
// refused.
//
// This is the part of WebAuthn tailgate needs and no more: one algorithm,
// ES256, which every platform authenticator supports; no attestation, since
// nothing about the authenticator's make would change the decision; and no
// extensions.

const (
	// coseES256 is ECDSA with P-256 and SHA-256, the one algorithm offered.
	coseES256 = -7

	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttestedData = 0x40

	// passkeyTimeout is how long the browser gives the person to answer
	// the prompt. The pending request's own lifetime still bounds it.
	passkeyTimeout = 5 * time.Minute

	// maxCredentialID is WebAuthn's own bound on a credential ID.
	maxCredentialID = 1023
)

var b64 = base64.RawURLEncoding

// cborDecoder refuses duplicate keys, so a map cannot say two things.
var cborDecoder = func() cbor.DecMode {
	mode, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// passkeyCeremony is the pending request's half of a ceremony: the challenge
// the page was given, and whether it enrolls the person's first passkey or
// uses the one they have.
type passkeyCeremony struct {
	challenge []byte
	enroll    bool
}

// relyingParty is tailgate's origin as WebAuthn sees it.
type relyingParty struct {
	origin string
	id     string
}

func newRelyingParty(origin string) (relyingParty, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return relyingParty{}, err
	}
	return relyingParty{origin: origin, id: u.Hostname()}, nil
}

// userHandle names the person to the authenticator by a digest of the
// subject, so the authenticator stores no tailnet ID.
func userHandle(identity auth.Identity) []byte {
	sum := sha256.Sum256([]byte(identity.Subject))
	return sum[:]
}

// beginPasskey starts a ceremony for identity and returns the options the
// consent page passes to navigator.credentials, as JSON.
func (s *Server) beginPasskey(identity auth.Identity) (passkeyCeremony, []byte, error) {
	challenge := make([]byte, 32)
	rand.Read(challenge)
	enrolled := s.tokens.Passkeys(identity.Subject)
	timeout := passkeyTimeout.Milliseconds()

	var options any
	if len(enrolled) == 0 {
		options = map[string]any{
			"challenge": b64.EncodeToString(challenge),
			"rp":        map[string]string{"id": s.rp.id, "name": "tailgate"},
			"user": map[string]string{
				"id":          b64.EncodeToString(userHandle(identity)),
				"name":        identity.Email,
				"displayName": displayName(identity),
			},
			"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": coseES256}},
			"authenticatorSelection": map[string]string{
				"residentKey":      "preferred",
				"userVerification": "required",
			},
			"attestation": "none",
			"timeout":     timeout,
		}
	} else {
		allow := make([]map[string]string, len(enrolled))
		for i, p := range enrolled {
			allow[i] = map[string]string{"type": "public-key", "id": b64.EncodeToString(p.ID)}
		}
		options = map[string]any{
			"challenge":        b64.EncodeToString(challenge),
			"rpId":             s.rp.id,
			"allowCredentials": allow,
			"userVerification": "required",
			"timeout":          timeout,
		}
	}
	ceremony := passkeyCeremony{challenge: challenge, enroll: len(enrolled) == 0}
	page, err := json.Marshal(map[string]any{"enroll": ceremony.enroll, "publicKey": options})
	return ceremony, page, err
}

// passkeyResponse is what the consent page's script posts: the browser's
// PublicKeyCredential with every buffer base64url-encoded.
type passkeyResponse struct {
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

// finishPasskey verifies the passkey response the consent form carried and
// records it: the passkey enrolled on the first approval, its counter on
// every later one. Any error means the approval was not proven.
func (s *Server) finishPasskey(identity auth.Identity, ceremony passkeyCeremony, posted string) error {
	if posted == "" {
		return errors.New("no passkey response")
	}
	var response passkeyResponse
	if err := json.Unmarshal([]byte(posted), &response); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if response.Type != "public-key" {
		return fmt.Errorf("credential type %q", response.Type)
	}
	rawID, err := b64.DecodeString(response.RawID)
	if err != nil || len(rawID) == 0 || len(rawID) > maxCredentialID {
		return errors.New("malformed credential ID")
	}
	clientData, err := b64.DecodeString(response.Response.ClientDataJSON)
	if err != nil {
		return errors.New("malformed client data")
	}

	if ceremony.enroll {
		if err := s.verifyClientData(clientData, "webauthn.create", ceremony.challenge); err != nil {
			return err
		}
		passkey, err := s.verifyAttestation(response.Response.AttestationObject)
		if err != nil {
			return err
		}
		if !bytes.Equal(passkey.ID, rawID) {
			return errors.New("attested credential ID differs from the response's")
		}
		return s.tokens.EnrollPasskey(identity.Subject, passkey)
	}

	if err := s.verifyClientData(clientData, "webauthn.get", ceremony.challenge); err != nil {
		return err
	}
	var passkey auth.Passkey
	for _, p := range s.tokens.Passkeys(identity.Subject) {
		if bytes.Equal(p.ID, rawID) {
			passkey = p
		}
	}
	if passkey.ID == nil {
		return errors.New("the credential is not this person's passkey")
	}
	if response.Response.UserHandle != "" {
		handle, err := b64.DecodeString(response.Response.UserHandle)
		if err != nil || !bytes.Equal(handle, userHandle(identity)) {
			return errors.New("user handle names someone else")
		}
	}
	authData, err := b64.DecodeString(response.Response.AuthenticatorData)
	if err != nil {
		return errors.New("malformed authenticator data")
	}
	flags, count, _, err := s.parseAuthData(authData)
	if err != nil {
		return err
	}
	if flags&flagAttestedData != 0 {
		return errors.New("an assertion carries attested credential data")
	}
	signature, err := b64.DecodeString(response.Response.Signature)
	if err != nil {
		return errors.New("malformed signature")
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), passkey.PublicKey)
	if err != nil {
		return fmt.Errorf("stored public key: %w", err)
	}
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(authData[:len(authData):len(authData)], clientHash[:]...))
	if !ecdsa.VerifyASN1(key, signed[:], signature) {
		return errors.New("signature does not verify")
	}
	// An authenticator that counts must count up. Synced passkeys report
	// zero every time, which says nothing either way.
	if (count != 0 || passkey.SignCount != 0) && count <= passkey.SignCount {
		return fmt.Errorf("signature counter %d did not advance past %d", count, passkey.SignCount)
	}
	passkey.SignCount = count
	return s.tokens.UpdatePasskey(identity.Subject, passkey)
}

// verifyClientData checks what the browser says it signed: the ceremony,
// the challenge this page was given, and tailgate's own origin, not framed by
// another.
func (s *Server) verifyClientData(raw []byte, ceremony string, challenge []byte) error {
	var data struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("decode client data: %w", err)
	}
	got, err := b64.DecodeString(data.Challenge)
	switch {
	case data.Type != ceremony:
		return fmt.Errorf("client data type %q, want %q", data.Type, ceremony)
	case err != nil || subtle.ConstantTimeCompare(got, challenge) != 1:
		return errors.New("challenge is not this request's")
	case data.Origin != s.rp.origin:
		return fmt.Errorf("origin %q is not tailgate's", data.Origin)
	case data.CrossOrigin:
		return errors.New("ceremony ran in a cross-origin frame")
	}
	return nil
}

// parseAuthData checks the authenticator data's relying party and flags, and
// returns the flags, the signature counter, and what follows them.
func (s *Server) parseAuthData(authData []byte) (flags byte, count uint32, rest []byte, err error) {
	if len(authData) < 37 {
		return 0, 0, nil, errors.New("authenticator data is too short")
	}
	rpHash := sha256.Sum256([]byte(s.rp.id))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		return 0, 0, nil, errors.New("authenticator data names another relying party")
	}
	flags = authData[32]
	if flags&flagUserPresent == 0 || flags&flagUserVerified == 0 {
		return 0, 0, nil, errors.New("the person was not verified")
	}
	return flags, binary.BigEndian.Uint32(authData[33:37]), authData[37:], nil
}

// verifyAttestation reads the new passkey out of an attestation object. The
// attestation statement is not checked, since none was asked for and the
// authenticator's make would not change the decision.
func (s *Server) verifyAttestation(encoded string) (auth.Passkey, error) {
	raw, err := b64.DecodeString(encoded)
	if err != nil {
		return auth.Passkey{}, errors.New("malformed attestation object")
	}
	var object struct {
		AuthData []byte `cbor:"authData"`
	}
	if err := cborDecoder.Unmarshal(raw, &object); err != nil {
		return auth.Passkey{}, fmt.Errorf("decode attestation object: %w", err)
	}
	flags, count, rest, err := s.parseAuthData(object.AuthData)
	if err != nil {
		return auth.Passkey{}, err
	}
	if flags&flagAttestedData == 0 || len(rest) < 18 {
		return auth.Passkey{}, errors.New("no attested credential data")
	}
	idLen := int(binary.BigEndian.Uint16(rest[16:18])) // after the 16-byte AAGUID
	rest = rest[18:]
	if idLen == 0 || idLen > maxCredentialID || len(rest) < idLen {
		return auth.Passkey{}, errors.New("malformed credential ID")
	}
	id, rest := rest[:idLen], rest[idLen:]

	var key struct {
		Kty int    `cbor:"1,keyasint"`
		Alg int    `cbor:"3,keyasint"`
		Crv int    `cbor:"-1,keyasint"`
		X   []byte `cbor:"-2,keyasint"`
		Y   []byte `cbor:"-3,keyasint"`
	}
	if _, err := cborDecoder.UnmarshalFirst(rest, &key); err != nil {
		return auth.Passkey{}, fmt.Errorf("decode public key: %w", err)
	}
	// EC2 key type, ES256, P-256.
	if key.Kty != 2 || key.Alg != coseES256 || key.Crv != 1 || len(key.X) != 32 || len(key.Y) != 32 {
		return auth.Passkey{}, errors.New("public key is not an ES256 P-256 key")
	}
	point := append(append([]byte{0x04}, key.X...), key.Y...)
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return auth.Passkey{}, fmt.Errorf("public key: %w", err)
	}
	return auth.Passkey{ID: bytes.Clone(id), PublicKey: point, SignCount: count}, nil
}
