package authserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/bendrucker/tailgate/internal/auth"
)

// These tests hold the verifier in passkey.go to go-webauthn, which tailgate
// uses here and does not ship. Every answer to a ceremony is put to both,
// and they must agree on whether it proves the approval and, when it does,
// on the passkey and its counter.
//
// The library is configured the way tailgate's own ceremony asks: ES256,
// user verification required, tailgate's origin only, no cross-origin frames,
// no extensions. It checks the attestation statement and tailgate does not,
// so the library is handed the attestation object with its statement
// replaced by "none". That is the one place the two are meant to differ.

var (
	oracleRP        = relyingParty{origin: "https://tailgate.example.ts.net", id: "tailgate.example.ts.net"}
	oracleChallenge = bytes.Repeat([]byte{0x5a}, 32)
	oracleHandle    = userHandle(auth.Identity{Subject: "person"})
)

type oracleUser struct {
	credentials []webauthn.Credential
}

func (oracleUser) WebAuthnID() []byte                           { return oracleHandle }
func (oracleUser) WebAuthnName() string                         { return "person@example.com" }
func (oracleUser) WebAuthnDisplayName() string                  { return "Person" }
func (u oracleUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func newOracle(t testing.TB) *webauthn.WebAuthn {
	t.Helper()
	w, err := webauthn.New(&webauthn.Config{
		RPID:          oracleRP.id,
		RPDisplayName: "tailgate",
		RPOrigins:     []string{oracleRP.origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// libraryEnroll is go-webauthn's verdict on an answer to a creation ceremony.
func libraryEnroll(w *webauthn.WebAuthn, posted string) (auth.Passkey, *webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(withoutAttestation(posted)))
	if err != nil {
		return auth.Passkey{}, nil, err
	}
	credential, err := w.CreateCredential(oracleUser{}, webauthn.SessionData{
		Challenge:        b64.EncodeToString(oracleChallenge),
		RelyingPartyID:   oracleRP.id,
		UserID:           oracleHandle,
		UserVerification: protocol.VerificationRequired,
		CredParams:       []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256}},
	}, parsed)
	if err != nil {
		return auth.Passkey{}, nil, err
	}
	passkey, err := passkeyOf(credential)
	return passkey, credential, err
}

// libraryLogin is go-webauthn's verdict on an answer to a get ceremony for
// the enrolled credential. A counter that did not advance is a clone warning
// to the library and a refusal to tailgate, so it counts as a refusal here.
func libraryLogin(w *webauthn.WebAuthn, enrolled webauthn.Credential, posted string) (auth.Passkey, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(posted))
	if err != nil {
		return auth.Passkey{}, err
	}
	credential, err := w.ValidateLogin(oracleUser{credentials: []webauthn.Credential{enrolled}}, webauthn.SessionData{
		Challenge:            b64.EncodeToString(oracleChallenge),
		RelyingPartyID:       oracleRP.id,
		UserID:               oracleHandle,
		AllowedCredentialIDs: [][]byte{enrolled.ID},
		UserVerification:     protocol.VerificationRequired,
	}, parsed)
	if err != nil {
		return auth.Passkey{}, err
	}
	if credential.Authenticator.CloneWarning {
		return auth.Passkey{}, errors.New("clone warning")
	}
	return passkeyOf(credential)
}

// passkeyOf is the library's credential in the form tailgate stores.
func passkeyOf(c *webauthn.Credential) (auth.Passkey, error) {
	key, err := webauthncose.ParsePublicKey(c.PublicKey)
	if err != nil {
		return auth.Passkey{}, err
	}
	ec, ok := key.(webauthncose.EC2PublicKeyData)
	if !ok || len(ec.XCoord) != 32 || len(ec.YCoord) != 32 {
		return auth.Passkey{}, fmt.Errorf("library credential has a %T key", key)
	}
	point := append(append([]byte{0x04}, ec.XCoord...), ec.YCoord...)
	return auth.Passkey{ID: c.ID, PublicKey: point, SignCount: c.Authenticator.SignCount, BackupEligible: c.Flags.BackupEligible}, nil
}

// withoutAttestation replaces the attestation statement in a posted creation
// answer with "none", keeping the authenticator data. Anything it cannot
// read is left for the library to refuse.
func withoutAttestation(posted string) string {
	var answer struct {
		Response struct {
			AttestationObject string `json:"attestationObject"`
		} `json:"response"`
	}
	if json.Unmarshal([]byte(posted), &answer) != nil || answer.Response.AttestationObject == "" ||
		strings.Count(posted, `"`+answer.Response.AttestationObject+`"`) != 1 {
		return posted
	}
	raw, err := b64.DecodeString(answer.Response.AttestationObject)
	if err != nil {
		return posted
	}
	var object struct {
		AuthData []byte `cbor:"authData"`
	}
	if cbor.Unmarshal(raw, &object) != nil || object.AuthData == nil {
		return posted
	}
	encoded, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": object.AuthData})
	if err != nil {
		return posted
	}
	return strings.Replace(posted, answer.Response.AttestationObject, b64.EncodeToString(encoded), 1)
}

// agree fails the test unless tailgate and the library reach the same
// verdict, and the same passkey when both accept.
func agree(t *testing.T, posted string, ours auth.Passkey, ourErr error, theirs auth.Passkey, theirErr error) {
	t.Helper()
	switch {
	case (ourErr == nil) != (theirErr == nil):
		t.Fatalf("verdicts differ on %s\ntailgate: %v\ngo-webauthn: %v", posted, ourErr, theirErr)
	case ourErr == nil && !reflect.DeepEqual(ours, theirs):
		t.Fatalf("passkeys differ on %s\ntailgate: %+v\ngo-webauthn: %+v", posted, ours, theirs)
	}
}

// oracleKit is a software authenticator enrolled with both verifiers, and
// the pieces the fuzz targets build answers from.
type oracleKit struct {
	library   *webauthn.WebAuthn
	key       *ecdsa.PrivateKey
	id        []byte
	ours      auth.Passkey
	theirs    webauthn.Credential
	enrollAD  []byte
	assertAD  []byte
	clientGet []byte
	clientNew []byte
}

func newOracleKit(t testing.TB) *oracleKit {
	t.Helper()
	a := newAuthenticator(t, oracleRP.origin)
	k := &oracleKit{library: newOracle(t), key: a.key, id: a.id}
	k.clientNew = clientDataFor("webauthn.create", oracleChallenge, oracleRP.origin)
	k.clientGet = clientDataFor("webauthn.get", oracleChallenge, oracleRP.origin)
	k.enrollAD = authDataFor(oracleRP.id, flagUserPresent|flagUserVerified|flagAttestedData, 0)
	k.enrollAD = append(k.enrollAD, make([]byte, 16)...)
	k.enrollAD = binary.BigEndian.AppendUint16(k.enrollAD, uint16(len(a.id)))
	k.enrollAD = append(append(k.enrollAD, a.id...), a.coseKey()...)
	k.assertAD = authDataFor(oracleRP.id, flagUserPresent|flagUserVerified, 0)

	posted := k.creation(b64.EncodeToString(k.id), k.id, k.clientNew, noneAttestation(k.enrollAD))
	ours, err := oracleRP.verifyEnrollment(oracleChallenge, posted)
	if err != nil {
		t.Fatalf("tailgate refused the seed enrollment: %v", err)
	}
	_, theirs, err := libraryEnroll(k.library, posted)
	if err != nil {
		t.Fatalf("go-webauthn refused the seed enrollment: %v", err)
	}
	k.ours, k.theirs = ours, *theirs
	return k
}

func clientDataFor(kind string, challenge []byte, origin string) []byte {
	out, _ := json.Marshal(map[string]any{"type": kind, "challenge": b64.EncodeToString(challenge), "origin": origin, "crossOrigin": false})
	return out
}

func authDataFor(rpID string, flags byte, count uint32) []byte {
	hash := sha256.Sum256([]byte(rpID))
	out := append(hash[:], flags)
	return binary.BigEndian.AppendUint32(out, count)
}

func (k *oracleKit) creation(id string, rawID, clientData, attestation []byte) string {
	out, _ := json.Marshal(map[string]any{
		"id":                     id,
		"rawId":                  b64.EncodeToString(rawID),
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData),
			"attestationObject": b64.EncodeToString(attestation),
		},
	})
	return string(out)
}

func (k *oracleKit) assertion(id string, rawID, clientData, authData, signature, handle []byte) string {
	response := map[string]any{
		"clientDataJSON":    b64.EncodeToString(clientData),
		"authenticatorData": b64.EncodeToString(authData),
		"signature":         b64.EncodeToString(signature),
	}
	if handle != nil {
		response["userHandle"] = b64.EncodeToString(handle)
	}
	out, _ := json.Marshal(map[string]any{
		"id":                     id,
		"rawId":                  b64.EncodeToString(rawID),
		"type":                   "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               response,
	})
	return string(out)
}

func (k *oracleKit) sign(authData, clientData []byte) []byte {
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, _ := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	return signature
}

func (k *oracleKit) checkEnrollment(t *testing.T, posted string) {
	t.Helper()
	ours, ourErr := oracleRP.verifyEnrollment(oracleChallenge, posted)
	theirs, _, theirErr := libraryEnroll(k.library, posted)
	agree(t, posted, ours, ourErr, theirs, theirErr)
}

func (k *oracleKit) checkAssertion(t *testing.T, posted string) {
	t.Helper()
	ours, ourErr := oracleRP.verifyAssertion(oracleChallenge, posted, oracleHandle, []auth.Passkey{k.ours})
	theirs, theirErr := libraryLogin(k.library, k.theirs, posted)
	agree(t, posted, ours, ourErr, theirs, theirErr)
}

// TestPasskeyAgreesWithGoWebauthn puts the answers the refusal tests use,
// and the ways a browser may legitimately vary one, to both verifiers.
func TestPasskeyAgreesWithGoWebauthn(t *testing.T) {
	k := newOracleKit(t)
	creations, assertions := k.cases()
	for name, posted := range creations {
		t.Run("create/"+name, func(t *testing.T) { k.checkEnrollment(t, posted) })
	}
	for name, posted := range assertions {
		t.Run("get/"+name, func(t *testing.T) { k.checkAssertion(t, posted) })
	}
}

// cases are answers to each ceremony, by what is wrong or unusual in them.
func (k *oracleKit) cases() (creations, assertions map[string]string) {
	id := b64.EncodeToString(k.id)

	creations = map[string]string{
		"valid":                       k.creation(id, k.id, k.clientNew, noneAttestation(k.enrollAD)),
		"get client data":             k.creation(id, k.id, k.clientGet, noneAttestation(k.enrollAD)),
		"other origin":                k.creation(id, k.id, clientDataFor("webauthn.create", oracleChallenge, "https://evil.example"), noneAttestation(k.enrollAD)),
		"other challenge":             k.creation(id, k.id, clientDataFor("webauthn.create", make([]byte, 32), oracleRP.origin), noneAttestation(k.enrollAD)),
		"id differs from rawId":       k.creation(b64.EncodeToString([]byte("other")), k.id, k.clientNew, noneAttestation(k.enrollAD)),
		"rawId differs from attested": k.creation(b64.EncodeToString([]byte("other")), []byte("other"), k.clientNew, noneAttestation(k.enrollAD)),
	}
	withExtensions := append([]byte{}, k.enrollAD...)
	withExtensions[32] |= flagExtensionData
	creations["extension outputs"] = k.creation(id, k.id, k.clientNew, noneAttestation(append(withExtensions, 0xa0)))
	for name, flags := range map[string]byte{
		"no user verification": flagUserPresent | flagAttestedData,
		"no user presence":     flagUserVerified | flagAttestedData,
		"no attested data":     flagUserPresent | flagUserVerified,
		"backup eligible":      flagUserPresent | flagUserVerified | flagAttestedData | 0x08,
		"backed up":            flagUserPresent | flagUserVerified | flagAttestedData | 0x08 | 0x10,
		"backup state only":    flagUserPresent | flagUserVerified | flagAttestedData | 0x10,
		"extension data":       flagUserPresent | flagUserVerified | flagAttestedData | 0x80,
	} {
		ad := append([]byte{}, k.enrollAD...)
		ad[32] = flags
		creations[name] = k.creation(id, k.id, k.clientNew, noneAttestation(ad))
	}

	signed := func(clientData, authData []byte) string {
		return k.assertion(id, k.id, clientData, authData, k.sign(authData, clientData), oracleHandle)
	}
	counted := authDataFor(oracleRP.id, flagUserPresent|flagUserVerified, 7)
	assertions = map[string]string{
		"valid":             signed(k.clientGet, k.assertAD),
		"counted":           signed(k.clientGet, counted),
		"no user handle":    k.assertion(id, k.id, k.clientGet, k.assertAD, k.sign(k.assertAD, k.clientGet), nil),
		"other user":        k.assertion(id, k.id, k.clientGet, k.assertAD, k.sign(k.assertAD, k.clientGet), []byte("someone else")),
		"create type":       signed(k.clientNew, k.assertAD),
		"other origin":      signed(clientDataFor("webauthn.get", oracleChallenge, "https://evil.example"), k.assertAD),
		"other rp":          signed(k.clientGet, authDataFor("evil.example", flagUserPresent|flagUserVerified, 0)),
		"unsigned":          k.assertion(id, k.id, k.clientGet, k.assertAD, []byte{0x30, 0x00}, oracleHandle),
		"unknown passkey":   k.assertion("AQID", []byte{1, 2, 3}, k.clientGet, k.assertAD, k.sign(k.assertAD, k.clientGet), oracleHandle),
		"trailing bytes":    signed(k.clientGet, append(append([]byte{}, k.assertAD...), 0xa0)),
		"cross origin":      signed([]byte(`{"type":"webauthn.get","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","crossOrigin":true}`), k.assertAD),
		"own top origin":    signed([]byte(`{"type":"webauthn.get","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","topOrigin":"`+oracleRP.origin+`"}`), k.assertAD),
		"extension outputs": signed(k.clientGet, append(authDataFor(oracleRP.id, flagUserPresent|flagUserVerified|flagExtensionData, 0), 0xa0)),
		"extension junk":    signed(k.clientGet, append(authDataFor(oracleRP.id, flagUserPresent|flagUserVerified|flagExtensionData, 0), 0x01)),
		"top origin":        signed([]byte(`{"type":"webauthn.get","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","topOrigin":"https://evil.example"}`), k.assertAD),
		"extra client data": signed([]byte(`{"type":"webauthn.get","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","other_keys_can_be_added_here":"x"}`), k.assertAD),
	}
	for name, flags := range map[string]byte{
		"no user verification": flagUserPresent,
		"no user presence":     flagUserVerified,
		"attested data":        flagUserPresent | flagUserVerified | flagAttestedData,
		"backup eligible":      flagUserPresent | flagUserVerified | 0x08,
		"backup state only":    flagUserPresent | flagUserVerified | 0x10,
	} {
		assertions[name] = signed(k.clientGet, authDataFor(oracleRP.id, flags, 0))
	}
	return creations, assertions
}

// FuzzEnrollmentAgreesWithGoWebauthn varies the parts of a creation answer.
func FuzzEnrollmentAgreesWithGoWebauthn(f *testing.F) {
	k := newOracleKit(f)
	f.Add(b64.EncodeToString(k.id), k.id, k.clientNew, k.enrollAD)
	f.Add(b64.EncodeToString(k.id), k.id, k.clientGet, k.enrollAD[:37])
	extended := append(append([]byte{}, k.enrollAD...), 0xa1, 0x63, 'e', 'x', 't', 0xf5)
	extended[32] |= flagExtensionData | flagBackupEligible | flagBackedUp
	f.Add(b64.EncodeToString(k.id)+"=", k.id, []byte(`{"type":"webauthn.create","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","topOrigin":"`+oracleRP.origin+`"}`), extended)
	f.Fuzz(func(t *testing.T, id string, rawID, clientData, authData []byte) {
		if len(authData) > 0xffff {
			return
		}
		k.checkEnrollment(t, k.creation(id, rawID, clientData, noneAttestation(authData)))
	})
}

// FuzzAssertionAgreesWithGoWebauthn varies the parts of a get answer. When
// resign is set the answer is signed by the enrolled passkey whatever it
// says, so the checks behind the signature are reached too.
func FuzzAssertionAgreesWithGoWebauthn(f *testing.F) {
	k := newOracleKit(f)
	id := b64.EncodeToString(k.id)
	f.Add(id, k.id, k.clientGet, k.assertAD, []byte(nil), oracleHandle, true)
	f.Add(id, k.id, k.clientGet, k.assertAD, k.sign(k.assertAD, k.clientGet), []byte(nil), false)
	f.Add(id, k.id, []byte(`{"type":"webauthn.get","challenge":"`+b64.EncodeToString(oracleChallenge)+`","origin":"`+oracleRP.origin+`","crossOrigin":false,"topOrigin":"`+oracleRP.origin+`"}`),
		append(authDataFor(oracleRP.id, flagUserPresent|flagUserVerified|flagExtensionData, 9), 0xa1, 0x63, 'e', 'x', 't', 0xf5), []byte(nil), oracleHandle, true)
	f.Fuzz(func(t *testing.T, id string, rawID, clientData, authData, signature, handle []byte, resign bool) {
		if resign {
			signature = k.sign(authData, clientData)
		}
		k.checkAssertion(t, k.assertion(id, rawID, clientData, authData, signature, handle))
	})
}

// FuzzPostedAgreesWithGoWebauthn varies the posted JSON itself.
func FuzzPostedAgreesWithGoWebauthn(f *testing.F) {
	k := newOracleKit(f)
	creations, assertions := k.cases()
	for _, posted := range creations {
		f.Add(posted, true)
	}
	for _, posted := range assertions {
		f.Add(posted, false)
	}
	f.Fuzz(func(t *testing.T, posted string, enroll bool) {
		if enroll {
			k.checkEnrollment(t, posted)
		} else {
			k.checkAssertion(t, posted)
		}
	})
}
