package authserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
)

// enrollAnswer is what a POST that starts an enrollment answers.
type enrollAnswer struct {
	Request   string `json:"request"`
	Replace   bool   `json:"replace"`
	PublicKey struct {
		AuthenticatorSelection struct {
			ResidentKey string `json:"residentKey"`
		} `json:"authenticatorSelection"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
	Error string `json:"error"`
}

// codeFixture is a fixture where passkeys are enrolled only with codes.
func codeFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixture(t, func(o *Options) { o.FirstUseEnrollment = false })
}

func (f *fixture) createEnrollment(t *testing.T, email string, replace bool) string {
	t.Helper()
	link, err := f.server.CreateEnrollment(email, replace)
	if err != nil {
		t.Fatalf("CreateEnrollment: %v", err)
	}
	code, ok := strings.CutPrefix(link, f.server.origin+EnrollPath+"#")
	if !ok || code == "" {
		t.Fatalf("CreateEnrollment link = %q, want the enroll page with the code in its fragment", link)
	}
	return code
}

// beginEnrollment starts a ceremony and returns the server's answer and the
// ceremony a page would hand the authenticator.
func (f *fixture) beginEnrollment(t *testing.T, code string) (enrollAnswer, pageCeremony, *http.Response) {
	t.Helper()
	rec := f.post(EnrollPath, url.Values{"code": {code}}, true)
	var answer enrollAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode enrollment answer %q: %v", rec.Body.String(), err)
	}
	var ceremony pageCeremony
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &ceremony); err != nil {
			t.Fatalf("decode ceremony: %v", err)
		}
		ceremony.Enroll = true
	}
	return answer, ceremony, rec.Result()
}

func passkeyIDs(passkeys []auth.Passkey) [][]byte {
	ids := make([][]byte, len(passkeys))
	for i, p := range passkeys {
		ids[i] = p.ID
	}
	return ids
}

func TestEnrollmentCodeEnrollsAPasskey(t *testing.T) {
	existing := auth.Passkey{ID: []byte("existing-passkey"), PublicKey: []byte{4}}
	for _, tc := range []struct {
		name        string
		replace     bool
		wantExclude bool
		wantKept    bool
	}{
		{name: "beside the person's passkeys", wantExclude: true, wantKept: true},
		{name: "in place of the person's passkeys", replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := codeFixture(t)
			if err := f.tokens.AddPasskey(person().Subject, existing, false); err != nil {
				t.Fatalf("AddPasskey: %v", err)
			}
			code := f.createEnrollment(t, "You@Example.com", tc.replace)

			answer, ceremony, resp := f.beginEnrollment(t, code)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("begin = %d: %s", resp.StatusCode, answer.Error)
			}
			if got := answer.PublicKey.AuthenticatorSelection.ResidentKey; got != "required" {
				t.Errorf("residentKey = %q, want required", got)
			}
			excluded := len(answer.PublicKey.ExcludeCredentials) == 1 && answer.PublicKey.ExcludeCredentials[0].ID == base64.RawURLEncoding.EncodeToString(existing.ID)
			if excluded != tc.wantExclude {
				t.Errorf("excludeCredentials = %+v, want the existing passkey excluded: %v", answer.PublicKey.ExcludeCredentials, tc.wantExclude)
			}

			device := newAuthenticator(t, f.server.origin)
			rec := f.post(EnrollPath, url.Values{"code": {code}, "request": {answer.Request}, "credential": {device.answer(t, ceremony)}}, true)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("finish = %d: %s", rec.Code, rec.Body.String())
			}

			want := [][]byte{device.id}
			if tc.wantKept {
				want = [][]byte{existing.ID, device.id}
			}
			got := passkeyIDs(f.tokens.Passkeys(person().Subject))
			if len(got) != len(want) {
				t.Fatalf("enrolled passkeys = %q, want %q", got, want)
			}
			for i := range want {
				if !bytes.Equal(got[i], want[i]) {
					t.Errorf("enrolled passkeys = %q, want %q", got, want)
				}
			}

			// The new passkey approves a client, and the code is spent.
			f.passkey = device
			f.authorize(t)
			if again, _, resp := f.beginEnrollment(t, code); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("reusing the code = %d, want 400: %s", resp.StatusCode, again.Error)
			}
		})
	}
}

func TestEnrollmentRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		email  string
		code   func(code string) string
		remote bool
		want   int
	}{
		{name: "unknown code", email: "you@example.com", code: func(string) string { return "not-a-code" }, want: http.StatusBadRequest},
		{name: "code for another person", email: "someone@example.com", want: http.StatusForbidden},
		{name: "request with no tailnet peer", email: "you@example.com", remote: true, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := codeFixture(t)
			code := f.createEnrollment(t, tc.email, false)
			if tc.code != nil {
				code = tc.code(code)
			}
			rec := f.post(EnrollPath, url.Values{"code": {code}}, !tc.remote)
			if rec.Code != tc.want {
				t.Fatalf("begin = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if f.server.ceremonies.len() != 0 {
				t.Errorf("a refused enrollment started a ceremony")
			}
		})
	}
}

// A ceremony that fails spends the code, so a credential guessed against it
// gets one try.
func TestEnrollmentFailureSpendsTheCode(t *testing.T) {
	f := codeFixture(t)
	code := f.createEnrollment(t, "you@example.com", false)
	answer, ceremony, _ := f.beginEnrollment(t, code)

	device := newAuthenticator(t, f.server.origin)
	device.rpID = "evil.example.com"
	rec := f.post(EnrollPath, url.Values{"code": {code}, "request": {answer.Request}, "credential": {device.answer(t, ceremony)}}, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("finish with a passkey for another relying party = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if got := f.tokens.Passkeys(person().Subject); len(got) != 0 {
		t.Errorf("enrolled %d passkeys from a refused ceremony", len(got))
	}
	if _, _, resp := f.beginEnrollment(t, code); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("reusing the code after a failure = %d, want 400", resp.StatusCode)
	}
}

// Without first-use enrollment, a person with no passkey is told how to get
// one before tailgate fetches anything for the request.
func TestConsentWithoutAPasskeyNeedsAnEnrollmentCode(t *testing.T) {
	f := codeFixture(t)
	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /authorize = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "tailgate enroll you@example.com") {
		t.Errorf("page does not name the enroll command:\n%s", rec.Body.String())
	}
	if got := f.fetches.Load(); got != 0 {
		t.Errorf("fetched the client's metadata document %d times for a person with no passkey", got)
	}
}

func TestEnrollPage(t *testing.T) {
	f := codeFixture(t)
	if rec := f.get(EnrollPath, nil, false); rec.Code != http.StatusForbidden {
		t.Errorf("GET /enroll with no tailnet peer = %d, want 403", rec.Code)
	}
	rec := f.get(EnrollPath, nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /enroll = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	start := strings.Index(page, "<script>")
	end := strings.Index(page, "</script>")
	if start < 0 || end < start {
		t.Fatal("enroll page carries no script")
	}
	sum := sha256.Sum256([]byte(page[start+len("<script>") : end]))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if policy := rec.Header().Get("Content-Security-Policy"); !strings.Contains(policy, "; "+want+";") {
		t.Errorf("Content-Security-Policy = %q, want it to carry %q", policy, want)
	}
}
