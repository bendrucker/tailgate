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
	"slices"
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
// A passkey is enrolled with a code the operator creates on the host, which
// names the person it is for. Without node.state_dir there is no admin socket
// to create one, so there a person's first approval enrolls the passkey
// instead: nothing exists yet to prove it against, so that one ceremony is
// trusted on first use, and a second first-use enrollment is refused.
//
// This is the part of WebAuthn tailgate needs and no more: one algorithm,
// ES256, which every platform authenticator supports; no attestation, since
// nothing about the authenticator's make would change the decision; and no
// extensions.

const (
	// coseES256 is ECDSA with P-256 and SHA-256, the one algorithm offered.
	coseES256 = -7

	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackedUp       = 0x10
	flagAttestedData   = 0x40
	flagExtensionData  = 0x80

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
		options = s.creationOptions(identity, challenge, nil)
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

// creationOptions are the options for a ceremony that creates identity's
// passkey, excluding the passkeys in exclude so an authenticator already
// enrolled is not enrolled twice. The passkey must be discoverable, so a
// later sign-in can find it without tailgate naming the person first.
func (s *Server) creationOptions(identity auth.Identity, challenge []byte, exclude []auth.Passkey) map[string]any {
	options := map[string]any{
		"challenge": b64.EncodeToString(challenge),
		"rp":        map[string]string{"id": s.rp.id, "name": "tailgate"},
		"user": map[string]string{
			"id":          b64.EncodeToString(userHandle(identity)),
			"name":        identity.Email,
			"displayName": displayName(identity),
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
		list := make([]map[string]string, len(exclude))
		for i, p := range exclude {
			list[i] = map[string]string{"type": "public-key", "id": b64.EncodeToString(p.ID)}
		}
		options["excludeCredentials"] = list
	}
	return options
}

// passkeyResponse is what the consent page's script posts: the browser's
// PublicKeyCredential with every buffer base64url-encoded.
type passkeyResponse struct {
	ID       string `json:"id"`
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
	if ceremony.enroll {
		passkey, err := s.rp.verifyEnrollment(ceremony.challenge, posted)
		if err != nil {
			return err
		}
		return s.tokens.EnrollPasskey(identity.Subject, passkey)
	}
	passkey, err := s.rp.verifyAssertion(ceremony.challenge, posted, userHandle(identity), s.tokens.Passkeys(identity.Subject))
	if err != nil {
		return err
	}
	return s.tokens.UpdatePasskey(identity.Subject, passkey)
}

// decodeResponse reads the parts of a posted credential that both ceremonies
// share.
func decodeResponse(posted string) (response passkeyResponse, rawID, clientData []byte, err error) {
	if posted == "" {
		return response, nil, nil, errors.New("no passkey response")
	}
	if err := json.Unmarshal([]byte(posted), &response); err != nil {
		return response, nil, nil, fmt.Errorf("decode response: %w", err)
	}
	if response.Type != "public-key" {
		return response, nil, nil, fmt.Errorf("credential type %q", response.Type)
	}
	rawID, err = b64.DecodeString(response.RawID)
	if err != nil || len(rawID) == 0 || len(rawID) > maxCredentialID {
		return response, nil, nil, errors.New("malformed credential ID")
	}
	// id is rawId in base64url. Answering with two IDs would leave which one
	// was checked to whoever reads the response next.
	if id, err := b64.DecodeString(response.ID); err != nil || !bytes.Equal(id, rawID) {
		return response, nil, nil, errors.New("credential id differs from rawId")
	}
	clientData, err = b64.DecodeString(response.Response.ClientDataJSON)
	if err != nil {
		return response, nil, nil, errors.New("malformed client data")
	}
	return response, rawID, clientData, nil
}

// verifyEnrollment checks the answer to a creation ceremony for challenge
// and returns the passkey it creates.
func (rp relyingParty) verifyEnrollment(challenge []byte, posted string) (auth.Passkey, error) {
	response, rawID, clientData, err := decodeResponse(posted)
	if err != nil {
		return auth.Passkey{}, err
	}
	if err := rp.verifyClientData(clientData, "webauthn.create", challenge); err != nil {
		return auth.Passkey{}, err
	}
	passkey, err := rp.verifyAttestation(response.Response.AttestationObject)
	if err != nil {
		return auth.Passkey{}, err
	}
	if !bytes.Equal(passkey.ID, rawID) {
		return auth.Passkey{}, errors.New("attested credential ID differs from the response's")
	}
	return passkey, nil
}

// verifyAssertion checks the answer to a get ceremony for challenge against
// the person's handle and enrolled passkeys, and returns the passkey that
// signed it with its new counter.
func (rp relyingParty) verifyAssertion(challenge []byte, posted string, handle []byte, enrolled []auth.Passkey) (auth.Passkey, error) {
	response, rawID, clientData, err := decodeResponse(posted)
	if err != nil {
		return auth.Passkey{}, err
	}
	if err := rp.verifyClientData(clientData, "webauthn.get", challenge); err != nil {
		return auth.Passkey{}, err
	}
	var passkey auth.Passkey
	for _, p := range enrolled {
		if bytes.Equal(p.ID, rawID) {
			passkey = p
		}
	}
	if passkey.ID == nil {
		return auth.Passkey{}, errors.New("the credential is not this person's passkey")
	}
	if response.Response.UserHandle != "" {
		got, err := b64.DecodeString(response.Response.UserHandle)
		if err != nil || !bytes.Equal(got, handle) {
			return auth.Passkey{}, errors.New("user handle names someone else")
		}
	}
	authData, err := b64.DecodeString(response.Response.AuthenticatorData)
	if err != nil {
		return auth.Passkey{}, errors.New("malformed authenticator data")
	}
	data, err := rp.parseAuthData(authData, false)
	if err != nil {
		return auth.Passkey{}, err
	}
	if data.backupEligible != passkey.BackupEligible {
		return auth.Passkey{}, errors.New("the passkey's backup eligibility changed since it was enrolled")
	}
	signature, err := b64.DecodeString(response.Response.Signature)
	if err != nil {
		return auth.Passkey{}, errors.New("malformed signature")
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), passkey.PublicKey)
	if err != nil {
		return auth.Passkey{}, fmt.Errorf("stored public key: %w", err)
	}
	clientHash := sha256.Sum256(clientData)
	signed := sha256.Sum256(append(slices.Clip(authData), clientHash[:]...))
	if !ecdsa.VerifyASN1(key, signed[:], signature) {
		return auth.Passkey{}, errors.New("signature does not verify")
	}
	// An authenticator that counts must count up. Synced passkeys report
	// zero every time, which says nothing either way.
	if (data.count != 0 || passkey.SignCount != 0) && data.count <= passkey.SignCount {
		return auth.Passkey{}, fmt.Errorf("signature counter %d did not advance past %d", data.count, passkey.SignCount)
	}
	passkey.SignCount = data.count
	return passkey, nil
}

// verifyClientData checks what the browser says it signed: the ceremony,
// the challenge this page was given, and tailgate's own origin, not framed by
// another.
func (rp relyingParty) verifyClientData(raw []byte, ceremony string, challenge []byte) error {
	var data struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		TopOrigin   string `json:"topOrigin"`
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
	case data.Origin != rp.origin:
		return fmt.Errorf("origin %q is not tailgate's", data.Origin)
	case data.CrossOrigin || data.TopOrigin != "":
		return errors.New("ceremony ran in a cross-origin frame")
	}
	return nil
}

// authenticatorData is what parseAuthData reads out of the authenticator
// data: the counter, whether the passkey can be synced, and on enrollment the
// new passkey's ID and key.
type authenticatorData struct {
	count          uint32
	backupEligible bool
	credentialID   []byte
	publicKey      []byte
}

// parseAuthData reads authenticator data for tailgate's relying party,
// signed by a verified person. attested says whether it must carry a new
// passkey, as on enrollment, or must not, as on every approval after it.
// Extension outputs are read past and ignored, since none are asked for, and
// nothing may follow them.
func (rp relyingParty) parseAuthData(authData []byte, attested bool) (authenticatorData, error) {
	if len(authData) < 37 {
		return authenticatorData{}, errors.New("authenticator data is too short")
	}
	rpHash := sha256.Sum256([]byte(rp.id))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		return authenticatorData{}, errors.New("authenticator data names another relying party")
	}
	flags := authData[32]
	if flags&flagUserPresent == 0 || flags&flagUserVerified == 0 {
		return authenticatorData{}, errors.New("the person was not verified")
	}
	if flags&flagBackedUp != 0 && flags&flagBackupEligible == 0 {
		return authenticatorData{}, errors.New("authenticator data says a passkey that cannot be backed up is")
	}
	if (flags&flagAttestedData != 0) != attested {
		return authenticatorData{}, errors.New("attested credential data is where it does not belong")
	}
	data := authenticatorData{
		count:          binary.BigEndian.Uint32(authData[33:37]),
		backupEligible: flags&flagBackupEligible != 0,
	}
	rest := authData[37:]

	if attested {
		if len(rest) < 18 {
			return authenticatorData{}, errors.New("no attested credential data")
		}
		idLen := int(binary.BigEndian.Uint16(rest[16:18])) // after the 16-byte AAGUID
		rest = rest[18:]
		if idLen == 0 || idLen > maxCredentialID || len(rest) < idLen {
			return authenticatorData{}, errors.New("malformed credential ID")
		}
		data.credentialID, rest = bytes.Clone(rest[:idLen]), rest[idLen:]

		var key struct {
			Kty int    `cbor:"1,keyasint"`
			Alg int    `cbor:"3,keyasint"`
			Crv int    `cbor:"-1,keyasint"`
			X   []byte `cbor:"-2,keyasint"`
			Y   []byte `cbor:"-3,keyasint"`
		}
		var err error
		if rest, err = cborDecoder.UnmarshalFirst(rest, &key); err != nil {
			return authenticatorData{}, fmt.Errorf("decode public key: %w", err)
		}
		// EC2 key type, ES256, P-256.
		if key.Kty != 2 || key.Alg != coseES256 || key.Crv != 1 || len(key.X) != 32 || len(key.Y) != 32 {
			return authenticatorData{}, errors.New("public key is not an ES256 P-256 key")
		}
		point := append(append([]byte{0x04}, key.X...), key.Y...)
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			return authenticatorData{}, fmt.Errorf("public key: %w", err)
		}
		data.publicKey = point
	}

	if flags&flagExtensionData != 0 {
		var extensions map[string]cbor.RawMessage
		var err error
		if rest, err = cborDecoder.UnmarshalFirst(rest, &extensions); err != nil || extensions == nil {
			return authenticatorData{}, errors.New("malformed extension outputs")
		}
	}
	if len(rest) != 0 {
		return authenticatorData{}, errors.New("authenticator data has trailing bytes")
	}
	return data, nil
}

// verifyAttestation reads the new passkey out of an attestation object. The
// attestation statement is not checked, since none was asked for and the
// authenticator's make would not change the decision.
func (rp relyingParty) verifyAttestation(encoded string) (auth.Passkey, error) {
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
	data, err := rp.parseAuthData(object.AuthData, true)
	if err != nil {
		return auth.Passkey{}, err
	}
	return auth.Passkey{ID: data.credentialID, PublicKey: data.publicKey, SignCount: data.count, BackupEligible: data.backupEligible}, nil
}
