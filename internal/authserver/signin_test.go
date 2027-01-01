package authserver

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
)

// passkeyFixture runs the passkey profile: two configured people, no tailnet
// to ask, and passkeys enrolled only with codes.
func passkeyFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixture(t, func(o *Options) {
		o.FirstUseEnrollment = false
		o.People = []auth.Identity{person(), otherPerson()}
		o.Identify = nil
	})
}

func otherPerson() auth.Identity {
	return tailnetIdentity("67890", "other@example.com", "Other")
}

// publicRequest is a request from the internet, with no tailnet peer, and with
// the session cookie when one is given.
func (f *fixture) publicRequest(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if method == http.MethodGet {
		req = httptest.NewRequest(method, path+"?"+form.Encode(), nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", f.server.origin)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	if f.publicAddr.IsValid() {
		req = req.WithContext(auth.WithClientAddr(req.Context(), f.publicAddr))
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// enrollPublicly enrolls device for email with a code, from the internet.
func (f *fixture) enrollPublicly(t *testing.T, device *authenticator, email string) {
	t.Helper()
	code := f.createEnrollment(t, email, false)
	rec := f.publicRequest(http.MethodPost, EnrollPath, url.Values{"code": {code}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("begin enrollment = %d: %s", rec.Code, rec.Body.String())
	}
	var begun struct {
		Request string `json:"request"`
	}
	var ceremony pageCeremony
	if err := json.Unmarshal(rec.Body.Bytes(), &begun); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ceremony); err != nil {
		t.Fatal(err)
	}
	ceremony.Enroll = true
	rec = f.publicRequest(http.MethodPost, EnrollPath, url.Values{"code": {code}, "request": {begun.Request}, "credential": {device.answer(t, ceremony)}}, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("finish enrollment = %d: %s", rec.Code, rec.Body.String())
	}
}

// signInCeremony reads the request and ceremony in a sign-in page.
func signInCeremony(t *testing.T, page string) (string, pageCeremony) {
	t.Helper()
	match := ceremonyField.FindStringSubmatch(page)
	if match == nil || !strings.Contains(page, `id="signin"`) {
		t.Fatalf("page is not the sign-in page:\n%s", page)
	}
	var signIn struct {
		Request string `json:"request"`
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(match[1])), &signIn); err != nil {
		t.Fatal(err)
	}
	return signIn.Request, ceremonyOf(t, page)
}

// signIn answers the sign-in page in rec with device and returns the session
// cookie.
func (f *fixture) signIn(t *testing.T, rec *httptest.ResponseRecorder, device *authenticator) *http.Cookie {
	t.Helper()
	request, ceremony := signInCeremony(t, rec.Body.String())
	answer := f.publicRequest(http.MethodPost, SignInPath, url.Values{"request": {request}, "credential": {device.answer(t, ceremony)}}, nil)
	if answer.Code != http.StatusNoContent {
		t.Fatalf("POST /signin = %d: %s", answer.Code, answer.Body.String())
	}
	for _, c := range answer.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("sign-in set no session cookie")
	return nil
}

func TestPasskeyProfileSignsInBeforeTheClientFetch(t *testing.T) {
	f := passkeyFixture(t)
	f.enrollPublicly(t, f.passkey, "you@example.com")

	rec := f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize without a session = %d: %s", rec.Code, rec.Body.String())
	}
	if got := f.fetches.Load(); got != 0 {
		t.Fatalf("fetched the client's metadata document %d times before anyone signed in", got)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), signInScriptPolicy) {
		t.Errorf("sign-in page policy %q does not allow its script", rec.Header().Get("Content-Security-Policy"))
	}
	if _, ceremony := signInCeremony(t, rec.Body.String()); ceremony.PublicKey.RPID != f.server.passkeys.rp.id {
		t.Errorf("sign-in rpId = %q, want %q", ceremony.PublicKey.RPID, f.server.passkeys.rp.id)
	}

	cookie := f.signIn(t, rec, f.passkey)
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Errorf("session cookie = %+v, want __Host- attributes with SameSite=Lax", cookie)
	}

	rec = f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Allow Claude") {
		t.Fatalf("GET /authorize with a session = %d:\n%s", rec.Code, rec.Body.String())
	}
	request := requestField.FindStringSubmatch(rec.Body.String())[1]
	approval := url.Values{"request": {request}, "decision": {"approve"}, "credential": {f.passkey.answer(t, ceremonyOf(t, rec.Body.String()))}}
	rec = f.publicRequest(http.MethodPost, AuthorizePath, approval, cookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	tokens := f.redeem(t, f.codeForm(redirectQuery(t, rec, callback).Get("code")))
	identity, err := f.tokens.Verify(t.Context(), tokens.AccessToken, testResource)
	if err != nil || identity.Subject != person().Subject {
		t.Errorf("token identity = %+v, %v, want the person who signed in", identity, err)
	}
}

func TestPasskeyProfileGrantsShowWhereTheyWereApproved(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr netip.Addr
		want string
	}{
		{name: "address the ingress recovered", addr: netip.MustParseAddr("203.0.113.7"), want: "Passkey only · from 203.0.113.7</span>"},
		{name: "IPv4 address on a dual stack listener", addr: netip.MustParseAddr("::ffff:203.0.113.7"), want: "Passkey only · from 203.0.113.7</span>"},
		{name: "address the ingress could not recover", want: "Passkey only</span>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := passkeyFixture(t)
			f.publicAddr = tc.addr
			f.enrollPublicly(t, f.passkey, "you@example.com")
			cookie := f.signIn(t, f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), nil), f.passkey)
			page := f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), cookie).Body.String()
			approval := url.Values{"request": {requestField.FindStringSubmatch(page)[1]}, "decision": {"approve"}, "credential": {f.passkey.answer(t, ceremonyOf(t, page))}}
			rec := f.publicRequest(http.MethodPost, AuthorizePath, approval, cookie)
			f.redeem(t, f.codeForm(redirectQuery(t, rec, callback).Get("code")))

			grants := f.publicRequest(http.MethodGet, GrantsPath, nil, cookie).Body.String()
			if !strings.Contains(grants, tc.want) {
				t.Errorf("grants page lacks %q:\n%s", tc.want, grants)
			}
		})
	}
}

// The session only admits the person to the fetch: approving still takes a
// passkey signature over the consent page's own challenge.
func TestPasskeyProfileApprovalStillNeedsThePasskey(t *testing.T) {
	f := passkeyFixture(t)
	f.enrollPublicly(t, f.passkey, "you@example.com")
	cookie := f.signIn(t, f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), nil), f.passkey)

	rec := f.publicRequest(http.MethodGet, AuthorizePath, f.authorizeQuery(), cookie)
	request := requestField.FindStringSubmatch(rec.Body.String())[1]
	rec = f.publicRequest(http.MethodPost, AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}, "credential": {""}}, cookie)
	if got := redirectQuery(t, rec, callback).Get("error"); got != "access_denied" {
		t.Errorf("approval without a passkey redirected with error %q, want access_denied", got)
	}
}

func TestSignInRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		// twist bends the sign-in the page would post. page is the sign-in
		// page, for a twist that answers its ceremony with another passkey.
		twist func(t *testing.T, f *fixture, page string, form url.Values, req *http.Request)
		want  int
	}{
		{
			name: "posted from another site",
			twist: func(_ *testing.T, _ *fixture, _ string, _ url.Values, req *http.Request) {
				req.Header.Set("Origin", "https://evil.example.com")
			},
			want: http.StatusForbidden,
		},
		{
			name: "passkey tailgate never enrolled",
			twist: func(t *testing.T, f *fixture, page string, form url.Values, _ *http.Request) {
				t.Helper()
				stranger := newAuthenticator(t, f.server.origin)
				stranger.handle = userHandle(person())
				_, ceremony := signInCeremony(t, page)
				form.Set("credential", stranger.answer(t, ceremony))
			},
			want: http.StatusForbidden,
		},
		{
			name: "passkey claiming another person's handle",
			twist: func(t *testing.T, f *fixture, page string, form url.Values, _ *http.Request) {
				t.Helper()
				f.passkey.handle = userHandle(otherPerson())
				_, ceremony := signInCeremony(t, page)
				form.Set("credential", f.passkey.answer(t, ceremony))
			},
			want: http.StatusForbidden,
		},
		{
			name: "request the server never issued",
			twist: func(_ *testing.T, _ *fixture, _ string, form url.Values, _ *http.Request) {
				form.Set("request", "not-a-request")
			},
			want: http.StatusBadRequest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := passkeyFixture(t)
			f.enrollPublicly(t, f.passkey, "you@example.com")
			page := f.publicRequest(http.MethodGet, GrantsPath, nil, nil).Body.String()
			request, ceremony := signInCeremony(t, page)
			form := url.Values{"request": {request}, "credential": {f.passkey.answer(t, ceremony)}}

			req := httptest.NewRequest(http.MethodPost, SignInPath, nil)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", f.server.origin)
			tc.twist(t, f, page, form, req)
			req.Body = io.NopCloser(strings.NewReader(form.Encode()))

			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("POST /signin = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if len(rec.Result().Cookies()) != 0 || f.server.sessions.len() != 0 {
				t.Errorf("a refused sign-in started a session")
			}
		})
	}
}

func TestPasskeyProfileGrantsPageNeedsASession(t *testing.T) {
	f := passkeyFixture(t)
	f.enrollPublicly(t, f.passkey, "you@example.com")
	rec := f.publicRequest(http.MethodGet, GrantsPath, nil, nil)
	cookie := f.signIn(t, rec, f.passkey)
	rec = f.publicRequest(http.MethodGet, GrantsPath, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "you@example.com") {
		t.Fatalf("GET /grants with a session = %d:\n%s", rec.Code, rec.Body.String())
	}

	// An expired session gets the sign-in page again.
	f.clock.Advance(sessionTTL)
	signInCeremony(t, f.publicRequest(http.MethodGet, GrantsPath, nil, cookie).Body.String())
}

func TestPasskeyProfileEnrollsOnlyConfiguredPeople(t *testing.T) {
	f := passkeyFixture(t)
	if _, err := f.server.CreateEnrollment("stranger@example.com", false); err == nil {
		t.Error("CreateEnrollment for someone outside consent.people succeeded")
	}
	other := newAuthenticator(t, f.server.origin)
	f.enrollPublicly(t, other, "Other@Example.com")
	if got := f.tokens.Passkeys("67890"); len(got) != 1 {
		t.Errorf("the code for other@example.com enrolled %d passkeys for them", len(got))
	}
	if got := f.tokens.Passkeys(person().Subject); len(got) != 0 {
		t.Errorf("the code for other@example.com enrolled %d passkeys for you@example.com", len(got))
	}
}

func TestSignInIsOnlyServedUnderThePasskeyProfile(t *testing.T) {
	f := codeFixture(t)
	if f.server.Handles(SignInPath) {
		t.Error("Handles(SignInPath) under the tailnet profile")
	}
	if rec := f.publicRequest(http.MethodPost, SignInPath, url.Values{}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("POST /signin under the tailnet profile = %d, want 404", rec.Code)
	}
}
