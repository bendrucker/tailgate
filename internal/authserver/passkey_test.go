package authserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// authenticator is a software passkey: it answers the ceremonies the consent
// page starts the way a browser and a platform authenticator would, so the
// tests exercise the real verification. Its fields are what a test bends to
// make an answer wrong.
type authenticator struct {
	key     *ecdsa.PrivateKey
	id      []byte
	handle  []byte
	counter uint32

	origin string
	flags  byte
	// rpID, when set, is the relying party the authenticator signs for in
	// place of the one the page named.
	rpID string
}

func newAuthenticator(t testing.TB, origin string) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &authenticator{key: key, id: id, origin: origin, flags: flagUserPresent | flagUserVerified}
}

var ceremonyField = regexp.MustCompile(`data-ceremony="([^"]*)"`)

type pageCeremony struct {
	Enroll    bool `json:"enroll"`
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		RPID string `json:"rpId"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

// ceremonyOf reads the passkey ceremony a consent page carries.
func ceremonyOf(t testing.TB, page string) pageCeremony {
	t.Helper()
	match := ceremonyField.FindStringSubmatch(page)
	if match == nil {
		t.Fatalf("consent page carries no passkey ceremony:\n%s", page)
	}
	var c pageCeremony
	if err := json.Unmarshal([]byte(html.UnescapeString(match[1])), &c); err != nil {
		t.Fatalf("decode ceremony: %v", err)
	}
	return c
}

// answer is what the consent page's script would put in the credential
// field after the person confirms with this authenticator.
func (a *authenticator) answer(t testing.TB, c pageCeremony) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	kind := "webauthn.get"
	if c.Enroll {
		kind = "webauthn.create"
	}
	clientData := mustJSON(clientDataJSON{Type: kind, Challenge: c.PublicKey.Challenge, Origin: a.origin})

	rpID := c.PublicKey.RPID
	if c.Enroll {
		rpID = c.PublicKey.RP.ID
	}
	if a.rpID != "" {
		rpID = a.rpID
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append([]byte{}, rpHash[:]...)

	response := credentialResponse{ClientDataJSON: b64(clientData)}
	if c.Enroll {
		handle, err := base64.RawURLEncoding.DecodeString(c.PublicKey.User.ID)
		if err != nil {
			t.Fatalf("decode user handle: %v", err)
		}
		a.handle = handle
		authData = append(authData, a.flags|flagAttestedData)
		authData = binary.BigEndian.AppendUint32(authData, a.counter)
		authData = append(authData, make([]byte, 16)...) // AAGUID
		authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.id)))
		authData = append(authData, a.id...)
		authData = append(authData, a.coseKey()...)
		response.AttestationObject = b64(noneAttestation(authData))
		response.Transports = []string{"internal", "hybrid"}
	} else {
		a.counter++
		authData = append(authData, a.flags)
		authData = binary.BigEndian.AppendUint32(authData, a.counter)
		clientHash := sha256.Sum256(clientData)
		digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
		signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		response.AuthenticatorData = b64(authData)
		response.Signature = b64(signature)
		handle := b64(a.handle)
		response.UserHandle = &handle
	}

	encoded := mustJSON(credentialJSON{
		ID:                      b64(a.id),
		RawID:                   b64(a.id),
		Type:                    "public-key",
		AuthenticatorAttachment: "platform",
		Response:                response,
	})
	return string(encoded)
}

// mustJSON encodes a fixture built from types that always encode.
func mustJSON(v any) []byte {
	out, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return out
}

// clientDataJSON is the WebAuthn CollectedClientData a browser signs over.
type clientDataJSON struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// credentialJSON is a PublicKeyCredential as the consent page's script posts it.
type credentialJSON struct {
	ID                      string             `json:"id"`
	RawID                   string             `json:"rawId"`
	Type                    string             `json:"type"`
	AuthenticatorAttachment string             `json:"authenticatorAttachment,omitempty"`
	ClientExtensionResults  struct{}           `json:"clientExtensionResults"`
	Response                credentialResponse `json:"response"`
}

type credentialResponse struct {
	ClientDataJSON    string   `json:"clientDataJSON"`
	AttestationObject string   `json:"attestationObject,omitempty"`
	Transports        []string `json:"transports,omitempty"`
	AuthenticatorData string   `json:"authenticatorData,omitempty"`
	Signature         string   `json:"signature,omitempty"`
	UserHandle        *string  `json:"userHandle,omitempty"`
}

// coseKey is the EC2 P-256 public key in COSE form, CBOR written by hand:
// {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
func (a *authenticator) coseKey() []byte {
	point, _ := a.key.PublicKey.ECDH()
	raw := point.Bytes() // 0x04 || x || y
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, raw[1:33]...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, raw[33:65]...)
}

// noneAttestation is {"fmt": "none", "attStmt": {}, "authData": authData}.
func noneAttestation(authData []byte) []byte {
	out := []byte{0xa3, 0x63}
	out = append(out, "fmt"...)
	out = append(out, 0x64)
	out = append(out, "none"...)
	out = append(out, 0x67)
	out = append(out, "attStmt"...)
	out = append(out, 0xa0, 0x68)
	out = append(out, "authData"...)
	out = append(out, 0x59)
	out = binary.BigEndian.AppendUint16(out, uint16(len(authData)))
	return append(out, authData...)
}

// consentPage renders a consent page and returns its request handle and
// passkey ceremony.
func (f *fixture) consentPage(t testing.TB) (string, pageCeremony) {
	t.Helper()
	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	return requestField.FindStringSubmatch(page)[1], ceremonyOf(t, page)
}

// answerWith approves request with credential and returns the redirect's
// error, empty when a code was issued.
func (f *fixture) answerWith(t *testing.T, request, credential string) string {
	t.Helper()
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}, "credential": {credential}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	location := redirectQuery(t, rec, callback)
	if location.Get("error") == "" && location.Get("code") == "" {
		t.Fatal("redirect carries neither a code nor an error")
	}
	return location.Get("error")
}

// Every enrollment is logged as a warning naming the person and the device
// they approved from, and an approval signed by the passkey on record is not.
func TestPasskeyEnrollmentLoggedAsWarning(t *testing.T) {
	f := newFixture(t)
	var logs bytes.Buffer
	f.server.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	enrollments := func() []map[string]any {
		var records []map[string]any
		for line := range strings.Lines(logs.String()) {
			var r map[string]any
			if err := json.Unmarshal([]byte(line), &r); err == nil && r["msg"] == "passkey enrolled for a person with none on record" {
				records = append(records, r)
			}
		}
		return records
	}

	request, c := f.consentPage(t)
	if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
		t.Fatalf("enrollment refused: %s", err)
	}
	records := enrollments()
	if len(records) != 1 {
		t.Fatalf("enrollment logged %d times, want once:\n%s", len(records), logs.String())
	}
	want := map[string]any{"level": "WARN", "sub": "12345", "email": person().UserProfile.LoginName, "peer": peer.String(), "client_id": f.clientID}
	for key, value := range want {
		if records[0][key] != value {
			t.Errorf("%s = %v, want %v", key, records[0][key], value)
		}
	}

	logs.Reset()
	request, c = f.consentPage(t)
	if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
		t.Fatalf("approval with the enrolled passkey refused: %s", err)
	}
	if records := enrollments(); len(records) != 0 {
		t.Errorf("an approval with the passkey on record logged an enrollment: %v", records)
	}
}

func TestPasskeyEnrollsOnFirstApprovalThenSigns(t *testing.T) {
	f := newFixture(t)
	request, c := f.consentPage(t)
	if !c.Enroll {
		t.Fatal("a person with no passkey was asked to use one")
	}
	if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
		t.Fatalf("enrollment refused: %s", err)
	}
	if n := len(f.tokens.Passkeys("12345")); n != 1 {
		t.Fatalf("enrolled %d passkeys, want 1", n)
	}

	for range 2 {
		request, c = f.consentPage(t)
		if c.Enroll {
			t.Fatal("a person with a passkey was asked to enroll another")
		}
		if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
			t.Fatalf("approval with the enrolled passkey refused: %s", err)
		}
	}
}

func TestPasskeyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		// enrolled answers one consent first, so the refused answer is an
		// approval rather than the enrollment.
		enrolled bool
		answer   func(f *fixture, t *testing.T, c pageCeremony) string
	}{
		{
			name:   "no passkey response",
			answer: func(*fixture, *testing.T, pageCeremony) string { return "" },
		},
		{
			name:     "no passkey response once enrolled",
			enrolled: true,
			answer:   func(*fixture, *testing.T, pageCeremony) string { return "" },
		},
		{
			name: "enrollment without user verification",
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				f.passkey.flags = flagUserPresent
				return f.passkey.answer(t, c)
			},
		},
		{
			name:     "approval without user verification",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				f.passkey.flags = flagUserPresent
				return f.passkey.answer(t, c)
			},
		},
		{
			name:     "another origin",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				f.passkey.origin = "https://evil.example.com"
				return f.passkey.answer(t, c)
			},
		},
		{
			name:     "another relying party",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				f.passkey.rpID = "evil.example.com"
				return f.passkey.answer(t, c)
			},
		},
		{
			name:     "a signature by another key",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				forger := newAuthenticator(t, f.server.origin)
				forger.id, forger.handle, forger.counter = f.passkey.id, f.passkey.handle, f.passkey.counter
				return forger.answer(t, c)
			},
		},
		{
			name:     "another request's challenge",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, _ pageCeremony) string {
				t.Helper()
				_, other := f.consentPage(t)
				return f.passkey.answer(t, other)
			},
		},
		{
			name:     "a passkey that is not enrolled",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				stranger := newAuthenticator(t, f.server.origin)
				stranger.handle = f.passkey.handle
				return stranger.answer(t, c)
			},
		},
		{
			name:     "an enrollment once a passkey is enrolled",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				c.Enroll = true
				c.PublicKey.RP.ID = c.PublicKey.RPID
				c.PublicKey.User.ID = base64.RawURLEncoding.EncodeToString(f.passkey.handle)
				return newAuthenticator(t, f.server.origin).answer(t, c)
			},
		},
		{
			name:     "a signature counter that went backwards",
			enrolled: true,
			answer: func(f *fixture, t *testing.T, c pageCeremony) string {
				t.Helper()
				f.passkey.counter = 0
				return f.passkey.answer(t, c)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.enrolled {
				f.authorize(t) // enrolls, at counter 0
				f.authorize(t) // signs, advancing the stored counter to 1
			}
			before, codes := f.tokens.Passkeys("12345"), f.server.codes.len()

			request, c := f.consentPage(t)
			if err := f.answerWith(t, request, tc.answer(f, t, c)); err != "access_denied" {
				t.Fatalf("error = %q, want access_denied", err)
			}
			if f.server.codes.len() != codes {
				t.Error("a refused passkey minted a code")
			}
			if got := f.tokens.Passkeys("12345"); !reflect.DeepEqual(got, before) {
				t.Error("a refused passkey changed what is enrolled")
			}
		})
	}
}

// Two consent pages rendered before the first enrollment both offer to
// enroll. Only the first one answered enrolls, so a program racing the
// person to enroll its own key cannot add a second one beside theirs.
func TestPasskeyEnrollmentIsOnce(t *testing.T) {
	f := newFixture(t)
	first, c1 := f.consentPage(t)
	second, c2 := f.consentPage(t)
	if !c1.Enroll || !c2.Enroll {
		t.Fatal("both pages should offer enrollment")
	}
	if err := f.answerWith(t, first, f.passkey.answer(t, c1)); err != "" {
		t.Fatalf("first enrollment refused: %s", err)
	}
	if err := f.answerWith(t, second, newAuthenticator(t, f.server.origin).answer(t, c2)); err != "access_denied" {
		t.Fatalf("second enrollment error = %q, want access_denied", err)
	}
	if n := len(f.tokens.Passkeys("12345")); n != 1 {
		t.Errorf("enrolled %d passkeys, want 1", n)
	}
}

// The consent page's policy allows its one script by digest, and that digest
// must be of the script exactly as rendered.
func TestConsentScriptPolicy(t *testing.T) {
	f := newFixture(t)
	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	page := rec.Body.String()
	start := strings.Index(page, "<script>")
	end := strings.Index(page, "</script>")
	if start < 0 || end < start {
		t.Fatal("consent page carries no script")
	}
	sum := sha256.Sum256([]byte(page[start+len("<script>") : end]))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if policy := rec.Header().Get("Content-Security-Policy"); !strings.Contains(policy, "; "+want+";") {
		t.Errorf("Content-Security-Policy = %q, want it to carry %q", policy, want)
	}

	rec = f.get(GrantsPath, nil, true)
	if policy := rec.Header().Get("Content-Security-Policy"); strings.Contains(policy, "script-src") {
		t.Errorf("grants page allows a script: %q", policy)
	}
}

// Whatever a tailnet peer posts as the passkey response, verifying it
// returns an error or a passkey, never a panic.
func FuzzFinishPasskey(f *testing.F) {
	fx := newFixture(f)
	identity, _ := identityOf(person())
	_, page := fx.consentPage(f)
	f.Add(fx.passkey.answer(f, page), true)
	enrollCeremony, _, _ := fx.server.beginPasskey(identity)
	f.Add(`{"type":"public-key","rawId":"AA","response":{"clientDataJSON":"e30","attestationObject":"oA"}}`, true)
	f.Add(`{"type":"public-key","rawId":"AA","response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"}}`, false)
	f.Fuzz(func(_ *testing.T, posted string, enroll bool) {
		ceremony := enrollCeremony
		ceremony.enroll = enroll
		_ = fx.server.finishPasskey(identity, ceremony, posted)
	})
}
