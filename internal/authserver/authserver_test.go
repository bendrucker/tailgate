package authserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/cimd"
	"github.com/bendrucker/tailgate/internal/resource"
)

const (
	testFQDN     = "tailgate.example.ts.net"
	origin       = "https://tailgate.example.ts.net"
	testUpstream = "docs"
	testResource = origin + "/mcp/docs"
	callback     = "https://client.example.com/callback"
	loopbackCB   = "http://127.0.0.1/cb"
	verifier     = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

var (
	peer      = netip.MustParseAddrPort("100.101.102.103:52000")
	challenge = s256(verifier)
)

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// fakeIdentify answers for the identity source with whatever the test set,
// counting calls.
type fakeIdentify struct {
	mu    sync.Mutex
	calls int
	who   auth.Identity
	err   error
	// gone and memberErr are the membership lookup's answer.
	gone      bool
	memberErr error
}

func (f *fakeIdentify) member(_ context.Context, subject string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.gone && subject == f.who.Subject, f.memberErr
}

func (f *fakeIdentify) setMember(gone bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone, f.memberErr = gone, err
}

func (f *fakeIdentify) identify(_ context.Context, _ netip.AddrPort) (auth.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.who, f.err
}

// set changes who the fake names from now on, or the error it refuses with.
func (f *fakeIdentify) set(who auth.Identity, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.who, f.err = who, err
}

func (f *fakeIdentify) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func person() auth.Identity {
	return tailnetIdentity("12345", "you@example.com", "You")
}

// tailnetIdentity is the identity a tailnet identifier reports for a user.
func tailnetIdentity(subject, email, name string) auth.Identity {
	return auth.Identity{Subject: subject, Email: email, Claims: map[string]any{"name": name}}
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fakePolicy allows every caller unless a test denies an upstream, and keeps
// the identity of the last check so a test can see what policy was shown.
type fakePolicy struct {
	mu     sync.Mutex
	denied map[string]bool
	last   auth.Identity
}

func (p *fakePolicy) deny(upstream string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.denied == nil {
		p.denied = map[string]bool{}
	}
	p.denied[upstream] = true
}

func (p *fakePolicy) authorize(id auth.Identity, upstream string) auth.Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last = id
	if p.denied[upstream] {
		return auth.Decision{Identity: id, Upstream: upstream, Reason: "no matching rule"}
	}
	return auth.Decision{Identity: id, Upstream: upstream, Allow: true, Rule: "policy[0].allow[0]"}
}

type fixture struct {
	// publicAddr is the client address the router gives publicRequest, if any.
	publicAddr netip.Addr
	server     *Server
	tokens     *auth.Tokens
	identify   *fakeIdentify
	policy     *fakePolicy
	clock      *testClock
	clientID   string
	// passkey is the person's, and ceremonies holds each consent page's
	// passkey ceremony by request, so an approval the test does not answer
	// itself is signed the way the person's browser would sign it.
	passkey    *authenticator
	ceremonies map[string]pageCeremony
	t          testing.TB
	fetches    *atomic.Int64
}

func newFixture(t testing.TB, edits ...func(*Options)) *fixture {
	t.Helper()
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}

	fetches := new(atomic.Int64)
	var clientOrigin *httptest.Server
	clientOrigin = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"client_id":     clientOrigin.URL + r.URL.Path,
			"client_name":   "Claude",
			"client_uri":    "https://client.example.com",
			"redirect_uris": []string{callback, loopbackCB},
		})
		if err != nil {
			t.Errorf("encode client metadata: %v", err)
		}
	}))
	t.Cleanup(clientOrigin.Close)

	urls, err := resource.NewURLs(testFQDN, 443)
	if err != nil {
		t.Fatalf("NewURLs: %v", err)
	}
	tokens := auth.NewTokens(auth.WithClock(clock.Now))
	identify := &fakeIdentify{who: person()}
	policy := &fakePolicy{}
	opts := Options{
		Resources:   urls,
		HasUpstream: func(name string) bool { return name == testUpstream || name == "other" },
		Authorize:   policy.authorize,
		Tokens:      tokens,
		Identify:    identify.identify,
		Member:      identify.member,
		Clients:     cimd.NewFetcher(clientOrigin.Client(), cimd.WithClock(clock.Now)),
		Logger:      slog.New(slog.DiscardHandler),
		Clock:       clock.Now,
		// Most tests enroll the person's passkey on their first approval.
		// The enrollment code tests turn it off.
		FirstUseEnrollment: true,
	}
	for _, edit := range edits {
		edit(&opts)
	}
	server, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &fixture{
		server:     server,
		tokens:     tokens,
		identify:   identify,
		policy:     policy,
		clock:      clock,
		clientID:   clientOrigin.URL + "/oauth/client",
		passkey:    newAuthenticator(t, server.origin),
		ceremonies: map[string]pageCeremony{},
		t:          t,
		fetches:    fetches,
	}
}

// authorizeQuery is a complete, valid authorization request.
func (f *fixture) authorizeQuery() url.Values {
	return url.Values{
		"client_id":             {f.clientID},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"state":                 {"xyz"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {testResource},
	}
}

func onTailnet(r *http.Request) *http.Request {
	return r.WithContext(auth.WithPeerAddr(r.Context(), peer))
}

func (f *fixture) get(path string, query url.Values, tailnet bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path+"?"+query.Encode(), nil)
	if tailnet {
		req = onTailnet(req)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	if path == AuthorizePath && rec.Code == http.StatusOK {
		page := rec.Body.String()
		if match := requestField.FindStringSubmatch(page); match != nil {
			f.ceremonies[match[1]] = ceremonyOf(f.t, page)
		}
	}
	return rec
}

// post sends a form. An approval of a consent page that carries no
// credential field is signed with the person's passkey first; a test that
// means to send no passkey sends an empty credential.
func (f *fixture) post(path string, form url.Values, tailnet bool) *httptest.ResponseRecorder {
	if c, ok := f.ceremonies[form.Get("request")]; ok && path == AuthorizePath && form.Get("decision") == "approve" && !form.Has("credential") {
		form.Set("credential", f.passkey.answer(f.t, c))
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if tailnet {
		req = onTailnet(req)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

var requestField = regexp.MustCompile(`name="request" value="([^"]+)"`)

func (f *fixture) consent(t *testing.T, query url.Values) string {
	t.Helper()
	rec := f.get(AuthorizePath, query, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	match := requestField.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatalf("consent page carries no request field:\n%s", rec.Body.String())
	}
	return match[1]
}

// approve answers the consent page and returns the code the redirect carries.
func (f *fixture) approve(t *testing.T, request string) string {
	t.Helper()
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	location := redirectQuery(t, rec, callback)
	if location.Get("error") != "" {
		t.Fatalf("approval redirected with error %q: %s", location.Get("error"), location.Get("error_description"))
	}
	return location.Get("code")
}

func (f *fixture) authorize(t *testing.T) string {
	t.Helper()
	return f.approve(t, f.consent(t, f.authorizeQuery()))
}

func (f *fixture) codeForm(code string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {f.clientID},
		"code":          {code},
		"redirect_uri":  {callback},
		"code_verifier": {verifier},
	}
}

type tokenBody struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

func (f *fixture) redeem(t *testing.T, form url.Values) tokenBody {
	t.Helper()
	rec := f.post(TokenPath, form, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /token = %d: %s", rec.Code, rec.Body.String())
	}
	for header, want := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache", "Content-Type": "application/json"} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	var body tokenBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return body
}

// redirectQuery checks the redirect went to redirectURI, naming the issuer, and
// returns its query.
func redirectQuery(t *testing.T, rec *httptest.ResponseRecorder, redirectURI string) url.Values {
	t.Helper()
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location %q: %v", rec.Header().Get("Location"), err)
	}
	base := *location
	base.RawQuery = ""
	if base.String() != redirectURI {
		t.Fatalf("redirected to %s, want %s", base.String(), redirectURI)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	checkIssuer(t, location.Query())
	return location.Query()
}

// checkIssuer holds every authorization response to RFC 9207: it names the
// issuer once, spelled as the metadata spells it.
func checkIssuer(t *testing.T, response url.Values) {
	t.Helper()
	if got := response["iss"]; len(got) != 1 || got[0] != origin {
		t.Errorf("iss = %q, want %q once", got, origin)
	}
}

var backLink = regexp.MustCompile(`<p class="back"><a href="([^"]+)"`)

// returnLink checks an error page links to redirectURI, naming the issuer, and
// returns the link's query.
func returnLink(t *testing.T, rec *httptest.ResponseRecorder, redirectURI string) url.Values {
	t.Helper()
	match := backLink.FindStringSubmatch(rec.Body.String())
	if match == nil {
		t.Fatalf("page carries no link back to the client:\n%s", rec.Body.String())
	}
	location, err := url.Parse(html.UnescapeString(match[1]))
	if err != nil {
		t.Fatalf("parse link %q: %v", match[1], err)
	}
	base := *location
	base.RawQuery = ""
	if base.String() != redirectURI {
		t.Fatalf("link goes to %s, want %s", base.String(), redirectURI)
	}
	checkIssuer(t, location.Query())
	return location.Query()
}

func oauthError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error response %q: %v", rec.Body.String(), err)
	}
	return body.Error
}

func TestAuthorizationCodeFlow(t *testing.T) {
	f := newFixture(t)

	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	for _, want := range []string{"Claude", "127.0.0.1", "client.example.com", testUpstream, testResource, "you@example.com", "You"} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page does not show %q", want)
		}
	}
	// Referrer-Policy is asserted exactly because tightening it to no-referrer
	// nulls the Origin the consent form's POST carries, which the router then
	// refuses. See renderPage.
	for header, want := range map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; script-src " + consentScriptPolicy + "; connect-src 'self'",
		"Referrer-Policy":         "same-origin",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	request := requestField.FindStringSubmatch(page)
	if request == nil {
		t.Fatal("consent page carries no request field")
	}

	rec = f.post(AuthorizePath, url.Values{"request": {request[1]}, "decision": {"approve"}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	location := redirectQuery(t, rec, callback)
	if got := location.Get("state"); got != "xyz" {
		t.Errorf("state = %q, want xyz", got)
	}
	code := location.Get("code")
	if code == "" {
		t.Fatal("redirect carries no code")
	}
	if got := f.identify.count(); got != 2 {
		t.Errorf("identify called %d times, want once per request", got)
	}

	issued := f.redeem(t, f.codeForm(code))
	if issued.TokenType != "Bearer" || issued.ExpiresIn != int64(auth.DefaultAccessTokenTTL.Seconds()) || issued.Scope != "" {
		t.Errorf("token response = %+v", issued)
	}

	id, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	want := auth.Identity{
		Subject: "12345",
		Email:   "you@example.com",
		Claims: map[string]any{
			"sub":       "12345",
			"email":     "you@example.com",
			"name":      "You",
			"client_id": f.clientID,
			"aud":       testResource,
			"iat":       f.clock.Now().Unix(),
			"exp":       f.clock.Now().Add(auth.DefaultAccessTokenTTL).Unix(),
		},
	}
	if diff := cmp.Diff(want, id); diff != "" {
		t.Errorf("identity mismatch (-want +got):\n%s", diff)
	}
	if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, origin+"/mcp/other"); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("token verified for another upstream: %v", err)
	}

	refreshed := f.redeem(t, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
	})
	if _, err := f.tokens.Verify(t.Context(), refreshed.AccessToken, testResource); err != nil {
		t.Errorf("refreshed access token does not verify: %v", err)
	}
	rec = f.post(TokenPath, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
	}, false)
	if code := oauthError(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_grant" {
		t.Errorf("reusing a refresh token = %d %s, want 400 invalid_grant", rec.Code, code)
	}
}

// A replayed code means it leaked, and the tokens went to whoever redeemed it
// first, so the replay revokes them.
func TestCodeReplayRevokesIssuedTokens(t *testing.T) {
	f := newFixture(t)
	code := f.authorize(t)
	issued := f.redeem(t, f.codeForm(code))

	rec := f.post(TokenPath, f.codeForm(code), false)
	if errCode := oauthError(t, rec); rec.Code != http.StatusBadRequest || errCode != "invalid_grant" {
		t.Fatalf("replay = %d %s, want 400 invalid_grant", rec.Code, errCode)
	}
	if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("access token survived a code replay: %v", err)
	}
	rec = f.post(TokenPath, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
	}, false)
	if errCode := oauthError(t, rec); errCode != "invalid_grant" {
		t.Errorf("refresh token survived a code replay: %d %s", rec.Code, errCode)
	}
}

// Identification is impossible over Funnel, so both halves of /authorize
// answer a page telling the person where to go, and never ask WhoIs.
func TestAuthorizeRefusesRequestsWithNoTailnetPeer(t *testing.T) {
	var logs bytes.Buffer
	f := newFixture(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	request := f.consent(t, f.authorizeQuery())
	calls := f.identify.count()

	for _, tc := range []struct {
		name string
		rec  *httptest.ResponseRecorder
	}{
		{name: "consent page", rec: f.get(AuthorizePath, f.authorizeQuery(), false)},
		{name: "decision", rec: f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}}, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", tc.rec.Code)
			}
			if !strings.Contains(tc.rec.Body.String(), "tailnet") {
				t.Errorf("page does not say to use the tailnet:\n%s", tc.rec.Body.String())
			}
		})
	}
	if got := strings.Count(logs.String(), "from outside the tailnet"); got != 2 {
		t.Errorf("logged %d refusals, want 2:\n%s", got, logs.String())
	}
	if got := f.identify.count(); got != calls {
		t.Errorf("identify was called %d more times over Funnel", got-calls)
	}
	if _, ok := f.server.pending.take(request); !ok {
		t.Error("a Funnel request consumed the pending authorization")
	}
}

func TestAuthorizeRefusalsBeforeRedirect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(f *fixture, q url.Values)
		status int
		reason string
		// identified says the refusal comes after the person was identified,
		// once the request's own parameters passed.
		identified bool
	}{
		{
			name:   "client id missing",
			edit:   func(_ *fixture, q url.Values) { q.Del("client_id") },
			status: http.StatusBadRequest,
			reason: "Unknown client",
		},
		{
			name:   "client id not https",
			edit:   func(_ *fixture, q url.Values) { q.Set("client_id", "http://client.example.com/client") },
			status: http.StatusBadRequest,
			reason: "Unknown client",
		},
		{
			name:       "client document missing",
			edit:       func(_ *fixture, q url.Values) { q.Set("client_id", "https://client.invalid/client") },
			status:     http.StatusBadRequest,
			reason:     "Unknown client",
			identified: true,
		},
		{
			name:       "redirect uri not registered",
			edit:       func(_ *fixture, q url.Values) { q.Set("redirect_uri", "https://client.example.com/other") },
			status:     http.StatusBadRequest,
			reason:     "Redirect not registered",
			identified: true,
		},
		{
			name:       "redirect uri differing by port",
			edit:       func(_ *fixture, q url.Values) { q.Set("redirect_uri", "https://client.example.com:8443/callback") },
			status:     http.StatusBadRequest,
			reason:     "Redirect not registered",
			identified: true,
		},
		{
			name:       "redirect uri omitted with several registered",
			edit:       func(_ *fixture, q url.Values) { q.Del("redirect_uri") },
			status:     http.StatusBadRequest,
			reason:     "Redirect not registered",
			identified: true,
		},
		{
			name:   "repeated parameter",
			edit:   func(_ *fixture, q url.Values) { q.Add("redirect_uri", callback) },
			status: http.StatusBadRequest,
			reason: "repeats the redirect_uri",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			query := f.authorizeQuery()
			tc.edit(f, query)
			rec := f.get(AuthorizePath, query, true)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Errorf("redirected to %q before the redirect_uri was validated", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), tc.reason) {
				t.Errorf("page does not say %q:\n%s", tc.reason, rec.Body.String())
			}
			want := 0
			if tc.identified {
				want = 1
			}
			if got := f.identify.count(); got != want {
				t.Errorf("identify called %d times, want %d", got, want)
			}
		})
	}
}

// A request that fails after its redirect URI validates, and before anyone
// has seen a consent page, is answered with a page that links to the client
// with the error. Redirecting there would send whoever opened the link to a
// URI of the client's choosing with no one having agreed to anything.
func TestAuthorizeRefusalsBeforeConsentLinkToTheClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(q url.Values)
		want string
	}{
		{
			name: "response type token",
			edit: func(q url.Values) { q.Set("response_type", "token") },
			want: "unsupported_response_type",
		},
		{
			name: "no pkce",
			edit: func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") },
			want: "invalid_request",
		},
		{
			name: "plain pkce",
			edit: func(q url.Values) { q.Set("code_challenge_method", "plain"); q.Set("code_challenge", verifier) },
			want: "invalid_request",
		},
		{
			name: "malformed challenge",
			edit: func(q url.Values) { q.Set("code_challenge", "short") },
			want: "invalid_request",
		},
		{
			name: "no resource",
			edit: func(q url.Values) { q.Del("resource") },
			want: "invalid_target",
		},
		{
			name: "resource for an unconfigured upstream",
			edit: func(q url.Values) { q.Set("resource", origin+"/mcp/missing") },
			want: "invalid_target",
		},
		{
			name: "resource differing by trailing slash",
			edit: func(q url.Values) { q.Set("resource", testResource+"/") },
			want: "invalid_target",
		},
		{
			name: "resource at another origin",
			edit: func(q url.Values) { q.Set("resource", "https://other.example.ts.net/mcp/docs") },
			want: "invalid_target",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			query := f.authorizeQuery()
			tc.edit(query)
			rec := f.get(AuthorizePath, query, true)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Errorf("redirected to %q before anyone saw a consent page", got)
			}
			if requestField.MatchString(rec.Body.String()) {
				t.Error("refusal page carries a request a person could approve")
			}
			location := returnLink(t, rec, callback)
			if got := location.Get("error"); got != tc.want {
				t.Errorf("error = %q, want %q (%s)", got, tc.want, location.Get("error_description"))
			}
			if got := location.Get("state"); got != "xyz" {
				t.Errorf("state = %q, want xyz", got)
			}
			if location.Get("code") != "" {
				t.Error("an error link carries a code")
			}
		})
	}
}

// A pending table full of other people's requests is reported the same way:
// on a page, with the redirect left to the person.
func TestAuthorizeRefusesWhenThePendingTableIsFull(t *testing.T) {
	f := newFixture(t)
	for i := range maxPending {
		f.server.pending.put(pendingAuthorization{subject: "other-" + strconv.Itoa(i)})
	}
	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "" {
		t.Errorf("redirected to %q before anyone saw a consent page", got)
	}
	if got := returnLink(t, rec, callback).Get("error"); got != "temporarily_unavailable" {
		t.Errorf("error = %q, want temporarily_unavailable", got)
	}
}

func TestErrorLink(t *testing.T) {
	for _, tc := range []struct {
		name        string
		redirectURI string
		want        string
		to          string
	}{
		{name: "https", redirectURI: callback, want: callback + "?error=invalid_request&iss=https%3A%2F%2Ftailgate.example.ts.net&state=xyz", to: "client.example.com"},
		{name: "registered query is kept", redirectURI: callback + "?app=1", want: callback + "?app=1&error=invalid_request&iss=https%3A%2F%2Ftailgate.example.ts.net&state=xyz", to: "client.example.com"},
		{name: "registered iss is replaced", redirectURI: callback + "?iss=https%3A%2F%2Fevil.example", want: callback + "?error=invalid_request&iss=https%3A%2F%2Ftailgate.example.ts.net&state=xyz", to: "client.example.com"},
		{name: "loopback", redirectURI: "http://127.0.0.1:5000/cb", want: "http://127.0.0.1:5000/cb?error=invalid_request&iss=https%3A%2F%2Ftailgate.example.ts.net&state=xyz", to: "127.0.0.1:5000"},
		{name: "custom app scheme", redirectURI: "com.example.app:/callback", want: "com.example.app:/callback?error=invalid_request&iss=https%3A%2F%2Ftailgate.example.ts.net&state=xyz", to: "the client"},
		{name: "javascript", redirectURI: "javascript:alert(1)//"},
		{name: "javascript in another case", redirectURI: "JavaScript:alert(1)//"},
		{name: "data", redirectURI: "data:text/html,<script>alert(1)</script>"},
		{name: "vbscript", redirectURI: "vbscript:msgbox(1)"},
		{name: "file", redirectURI: "file:///etc/passwd"},
		{name: "relative", redirectURI: "/callback"},
		{name: "unparseable", redirectURI: "https://client.example.com/%zz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link, to, ok := (&Server{origin: origin}).errorLink(tc.redirectURI, "xyz", "invalid_request", "")
			if string(link) != tc.want || to != tc.to || ok != (tc.want != "") {
				t.Errorf("errorLink(%q) = %q, %q, %v, want %q, %q", tc.redirectURI, link, to, ok, tc.want, tc.to)
			}
		})
	}
}

// A connection with no person behind it is refused before the client's
// metadata document is fetched, so it cannot make tailgate fetch a URL of its
// choosing. The redirect URI is not yet validated, so the refusal is a page.
func TestAuthorizeRefusesUnidentifiedPeersBeforeFetching(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identify *fakeIdentify
	}{
		{
			name:     "peer cannot be identified",
			identify: &fakeIdentify{err: errors.New("peer not found")},
		},
		{
			name:     "tagged node",
			identify: &fakeIdentify{err: &auth.UnidentifiedError{Reason: "a tagged node cannot authorize a client, since no person is behind it"}},
		},
		{
			name:     "funnel relay",
			identify: &fakeIdentify{err: &auth.UnidentifiedError{Reason: "a Funnel relay cannot authorize a client, since no person is behind it"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.identify.set(tc.identify.who, tc.identify.err)
			rec := f.get(AuthorizePath, f.authorizeQuery(), true)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Errorf("redirected to %q before the redirect_uri was validated", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), "Not identified") {
				t.Errorf("page does not say the person was not identified:\n%s", rec.Body.String())
			}
			if got := f.fetches.Load(); got != 0 {
				t.Errorf("fetched the client's metadata document %d times for an unidentified peer", got)
			}
		})
	}
}

// Policy is asked before the client's metadata document is fetched, so a
// tailnet member no rule lets reach the upstream cannot make tailgate fetch a
// URL of their choosing.
func TestConsentAsksPolicyBeforeFetching(t *testing.T) {
	f := newFixture(t)
	f.policy.deny(testUpstream)
	query := f.authorizeQuery()
	query.Set("client_id", f.clientID+"-uncached")

	rec := f.get(AuthorizePath, query, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /authorize = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Errorf("redirected to %q before the redirect_uri was validated", rec.Header().Get("Location"))
	}
	if got := f.fetches.Load(); got != 0 {
		t.Errorf("fetched the client's metadata document %d times for a person policy denies", got)
	}
}

// A page that is not the browser's own navigation, such as a cross-site image
// naming /authorize, is refused before the person is identified or anything
// is fetched. A request with no fetch metadata is no such page.
func TestAuthorizeRefusesRequestsThatAreNotNavigations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers map[string]string
		status  int
	}{
		{name: "no fetch metadata", status: http.StatusOK},
		{name: "navigation", headers: map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site"}, status: http.StatusOK},
		{name: "image", headers: map[string]string{"Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors"}, status: http.StatusBadRequest},
		{name: "fetch", headers: map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors"}, status: http.StatusBadRequest},
		{name: "frame", headers: map[string]string{"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate"}, status: http.StatusBadRequest},
		{name: "destination alone", headers: map[string]string{"Sec-Fetch-Dest": "script"}, status: http.StatusBadRequest},
		{name: "mode alone", headers: map[string]string{"Sec-Fetch-Mode": "no-cors"}, status: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			req := onTailnet(httptest.NewRequest(http.MethodGet, AuthorizePath+"?"+f.authorizeQuery().Encode(), nil))
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				return
			}
			if got := f.identify.count(); got != 0 {
				t.Errorf("identify called %d times", got)
			}
			if got := f.fetches.Load(); got != 0 {
				t.Errorf("fetched the client's metadata document %d times", got)
			}
			if got := f.server.pending.len(); got != 0 {
				t.Errorf("refusal left %d pending requests", got)
			}
		})
	}
}

// One person opening consent pages without end, or a page doing it from
// their browser, holds only their own share of the pending table: their
// oldest page gives way to each new one, and everyone else is still served.
func TestPendingRequestsAreBoundedPerPerson(t *testing.T) {
	f := newFixture(t)
	first := f.consent(t, f.authorizeQuery())
	var last string
	for range maxPending {
		last = f.consent(t, f.authorizeQuery())
	}
	if got := f.server.pending.len(); got != maxPendingPerSubject {
		t.Errorf("one person holds %d pending requests, want %d", got, maxPendingPerSubject)
	}
	if _, ok := f.server.pending.peek(first); ok {
		t.Error("the person's oldest request outlived their cap")
	}
	if _, ok := f.server.pending.peek(last); !ok {
		t.Error("the person's newest request was evicted")
	}

	f.identify.who = tailnetIdentity("999", "them@example.com", "Them")
	if rec := f.get(AuthorizePath, f.authorizeQuery(), true); rec.Code != http.StatusOK {
		t.Fatalf("a second person's GET /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := f.server.pending.peek(last); !ok {
		t.Error("a second person's request evicted the first person's")
	}
}

func TestAuthorizeDefaultsAndLoopback(t *testing.T) {
	f := newFixture(t)
	query := f.authorizeQuery()
	query.Del("state")
	query.Set("redirect_uri", "http://127.0.0.1:53421/cb")

	request := f.consent(t, query)
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	location := redirectQuery(t, rec, "http://127.0.0.1:53421/cb")
	if location.Has("state") {
		t.Error("redirect carries a state the request never sent")
	}
	form := f.codeForm(location.Get("code"))
	form.Set("redirect_uri", "http://127.0.0.1:53421/cb")
	if issued := f.redeem(t, form); issued.AccessToken == "" {
		t.Error("token response carries no access token")
	}
}

// Consent asks policy before it offers the person a grant, so an approval
// never mints a token that every request would then refuse. The check sees
// the identity the token would carry, client and audience included.
func TestConsentRefusedWithoutPolicy(t *testing.T) {
	f := newFixture(t)
	f.policy.deny(testUpstream)

	rec := f.get(AuthorizePath, f.authorizeQuery(), true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /authorize = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), testUpstream) {
		t.Errorf("refusal does not name %q:\n%s", testUpstream, rec.Body.String())
	}
	if requestField.MatchString(rec.Body.String()) {
		t.Error("refusal page carries a request a person could approve")
	}
	if got := f.server.pending.len(); got != 0 {
		t.Errorf("refusal left %d pending requests", got)
	}
	want := auth.Identity{
		Subject: "12345",
		Email:   "you@example.com",
		Claims: map[string]any{
			"sub":       "12345",
			"email":     "you@example.com",
			"name":      "You",
			"client_id": f.clientID,
			"aud":       testResource,
		},
	}
	if diff := cmp.Diff(want, f.policy.last); diff != "" {
		t.Errorf("policy saw (-want +got):\n%s", diff)
	}
}

func TestDecisionRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		form     func(f *fixture, request string) url.Values
		identify *fakeIdentify
		advance  time.Duration
		// revoke denies the upstream after the consent page was served, as
		// a policy reload between the page and the person's answer would.
		revoke    bool
		status    int
		wantError string
		// keepsPending marks a refusal that never reached the pending
		// request, which therefore stays answerable.
		keepsPending bool
	}{
		{
			name: "denied",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}, "decision": {"deny"}}
			},
			status:    http.StatusSeeOther,
			wantError: "access_denied",
		},
		{
			name: "no decision",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}}
			},
			status:    http.StatusSeeOther,
			wantError: "access_denied",
		},
		{
			name: "unknown request",
			form: func(*fixture, string) url.Values {
				return url.Values{"request": {"nope"}, "decision": {"approve"}}
			},
			status:       http.StatusBadRequest,
			keepsPending: true,
		},
		{
			name: "expired request",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}, "decision": {"approve"}}
			},
			advance: pendingTTL,
			status:  http.StatusBadRequest,
		},
		{
			name: "another person answers",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}, "decision": {"approve"}}
			},
			identify:  &fakeIdentify{who: tailnetIdentity("999", "someone@example.com", "")},
			status:    http.StatusSeeOther,
			wantError: "access_denied",
		},
		{
			name: "person no longer identifiable",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}, "decision": {"approve"}}
			},
			identify:  &fakeIdentify{err: errors.New("peer not found")},
			status:    http.StatusSeeOther,
			wantError: "access_denied",
		},
		{
			name: "policy no longer allows the upstream",
			form: func(_ *fixture, request string) url.Values {
				return url.Values{"request": {request}, "decision": {"approve"}}
			},
			revoke:    true,
			status:    http.StatusSeeOther,
			wantError: "access_denied",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			request := f.consent(t, f.authorizeQuery())
			if tc.identify != nil {
				f.identify.set(tc.identify.who, tc.identify.err)
			}
			f.clock.Advance(tc.advance)
			if tc.revoke {
				f.policy.deny(testUpstream)
			}

			rec := f.post(AuthorizePath, tc.form(f, request), true)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.wantError != "" {
				location := redirectQuery(t, rec, callback)
				if got := location.Get("error"); got != tc.wantError {
					t.Errorf("error = %q, want %q", got, tc.wantError)
				}
			}
			if f.server.codes.len() != 0 {
				t.Error("a refused decision minted a code")
			}
			if tc.keepsPending {
				return
			}
			// The request is consumed either way, so it cannot be answered
			// twice.
			rec = f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}}, true)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("a second answer to the same request = %d, want 400", rec.Code)
			}
		})
	}
}

func TestTokenRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		form    func(f *fixture, code string) url.Values
		headers map[string]string
		advance time.Duration
		status  int
		want    string
	}{
		{
			name: "client secret offered",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("client_secret", "hunter2")
				return form
			},
			want: "invalid_client",
		},
		{
			name:    "basic auth offered",
			form:    func(f *fixture, code string) url.Values { return f.codeForm(code) },
			headers: map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("id:secret"))},
			status:  http.StatusUnauthorized,
			want:    "invalid_client",
		},
		{
			name: "client id not a metadata url",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("client_id", "my-app")
				return form
			},
			want: "invalid_client",
		},
		{
			name: "unsupported grant type",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("grant_type", "client_credentials")
				return form
			},
			want: "unsupported_grant_type",
		},
		{
			name:    "expired code",
			form:    func(f *fixture, code string) url.Values { return f.codeForm(code) },
			advance: codeTTL,
			want:    "invalid_grant",
		},
		{
			name: "another client's code",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("client_id", "https://other.example.com/client")
				return form
			},
			want: "invalid_grant",
		},
		{
			name: "redirect uri differs",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("redirect_uri", loopbackCB)
				return form
			},
			want: "invalid_grant",
		},
		{
			name: "client id repeated",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Add("client_id", "https://other.example.com/client")
				return form
			},
			want: "invalid_request",
		},
		{
			name: "resource repeated",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form["resource"] = []string{testResource, origin + "/mcp/other"}
				return form
			},
			want: "invalid_request",
		},
		{
			name: "wrong verifier",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("code_verifier", strings.Repeat("b", 43))
				return form
			},
			want: "invalid_grant",
		},
		{
			name: "verifier omitted",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Del("code_verifier")
				return form
			},
			want: "invalid_grant",
		},
		{
			name: "resource differs",
			form: func(f *fixture, code string) url.Values {
				form := f.codeForm(code)
				form.Set("resource", origin+"/mcp/other")
				return form
			},
			want: "invalid_target",
		},
		{
			name: "refresh token unknown",
			form: func(f *fixture, _ string) url.Values {
				return url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {strings.Repeat("c", 43)}}
			},
			want: "invalid_grant",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			code := f.authorize(t)
			f.clock.Advance(tc.advance)

			req := httptest.NewRequest(http.MethodPost, TokenPath, strings.NewReader(tc.form(f, code).Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)

			want := tc.status
			if want == 0 {
				want = http.StatusBadRequest
			}
			if rec.Code != want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body.String())
			}
			if got := rec.Header().Get("WWW-Authenticate"); (got != "") != (rec.Code == http.StatusUnauthorized) {
				t.Errorf("WWW-Authenticate = %q on a %d", got, rec.Code)
			}
			if got := oauthError(t, rec); got != tc.want {
				t.Errorf("error = %q, want %q: %s", got, tc.want, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

// A code that reaches redemption is consumed whether or not the
// redemption succeeds, so a client that gets the verifier wrong
// re-authorizes.
func TestRefusedRedemptionConsumesTheCode(t *testing.T) {
	f := newFixture(t)
	code := f.authorize(t)
	wrong := f.codeForm(code)
	wrong.Set("code_verifier", strings.Repeat("b", 43))
	if rec := f.post(TokenPath, wrong, false); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong verifier = %d", rec.Code)
	}
	rec := f.post(TokenPath, f.codeForm(code), false)
	if got := oauthError(t, rec); got != "invalid_grant" {
		t.Errorf("redeeming after a refused attempt = %d %s, want invalid_grant", rec.Code, got)
	}
}

func TestRefreshRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *fixture, form url.Values)
		want string
	}{
		{
			name: "another client",
			edit: func(_ *fixture, form url.Values) { form.Set("client_id", "https://other.example.com/client") },
			want: "invalid_grant",
		},
		{
			name: "resource differs",
			edit: func(_ *fixture, form url.Values) { form.Set("resource", origin+"/mcp/other") },
			want: "invalid_target",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			issued := f.redeem(t, f.codeForm(f.authorize(t)))
			form := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {issued.RefreshToken}}
			tc.edit(f, form)

			rec := f.post(TokenPath, form, false)
			if got := oauthError(t, rec); rec.Code != http.StatusBadRequest || got != tc.want {
				t.Errorf("refresh = %d %s, want 400 %s", rec.Code, got, tc.want)
			}
		})
	}
}

// A refresh refused for its own resource leaves the token in place, so a
// client that mistyped a parameter corrects it instead of starting over.
func TestRefreshRefusedForItsParametersKeepsTheToken(t *testing.T) {
	f := newFixture(t)
	issued := f.redeem(t, f.codeForm(f.authorize(t)))
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {issued.RefreshToken}}

	form.Set("resource", origin+"/mcp/other")
	if rec := f.post(TokenPath, form, false); rec.Code != http.StatusBadRequest {
		t.Fatalf("refresh for another resource = %d, want 400", rec.Code)
	}
	form.Set("resource", testResource)
	if refreshed := f.redeem(t, form); refreshed.RefreshToken == issued.RefreshToken {
		t.Error("the retried refresh did not rotate the token")
	}
}

// A departure from the tailnet ends the grant at its next refresh, and a failed
// lookup leaves the grant for a retry.
func TestRefreshChecksMembership(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gone   bool
		err    error
		status int
		code   string
		// kept means the grant works again once the lookup finds the person.
		kept bool
	}{
		{name: "person gone", gone: true, status: http.StatusBadRequest, code: "invalid_grant"},
		{name: "lookup failed", gone: true, err: errors.New("no network map"), status: http.StatusServiceUnavailable, code: "temporarily_unavailable", kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			issued := f.redeem(t, f.codeForm(f.authorize(t)))
			form := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {issued.RefreshToken}}

			f.identify.setMember(tc.gone, tc.err)
			rec := f.post(TokenPath, form, false)
			if code := oauthError(t, rec); rec.Code != tc.status || code != tc.code {
				t.Fatalf("refresh = %d %s, want %d %s", rec.Code, code, tc.status, tc.code)
			}
			if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource); (err == nil) != tc.kept {
				t.Errorf("access token after the refusal: %v, want it kept: %v", err, tc.kept)
			}

			f.identify.setMember(false, nil)
			want := http.StatusBadRequest
			if tc.kept {
				want = http.StatusOK
			}
			if rec := f.post(TokenPath, form, false); rec.Code != want {
				t.Errorf("refresh once the person is found = %d, want %d", rec.Code, want)
			}
		})
	}
}

// A refresh token the store would refuse anyway never reaches the tailnet, and
// one from another client is still answered as a leak.
func TestRefreshLeakPrecedesMembership(t *testing.T) {
	f := newFixture(t)
	issued := f.redeem(t, f.codeForm(f.authorize(t)))
	f.identify.setMember(false, errors.New("no network map"))
	rec := f.post(TokenPath, url.Values{"grant_type": {"refresh_token"}, "client_id": {"https://other.example.com/client"}, "refresh_token": {issued.RefreshToken}}, false)
	if code := oauthError(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_grant" {
		t.Fatalf("refresh by another client = %d %s, want 400 invalid_grant", rec.Code, code)
	}
	if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("leaked grant still verifies: %v", err)
	}
}

// An OAuth 2.1 client sends no redirect_uri with its code, and a parameter with
// no value counts as one that was not sent.
func TestTokenRequestOmissions(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(form url.Values)
	}{
		{name: "no redirect uri", edit: func(form url.Values) { form.Del("redirect_uri") }},
		{name: "empty redirect uri", edit: func(form url.Values) { form.Set("redirect_uri", "") }},
		{name: "empty resource", edit: func(form url.Values) { form.Set("resource", "") }},
		{name: "empty client secret", edit: func(form url.Values) { form.Set("client_secret", "") }},
		{name: "unread parameter repeated", edit: func(form url.Values) { form["audience"] = []string{"a", "b"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			form := f.codeForm(f.authorize(t))
			tc.edit(form)
			if issued := f.redeem(t, form); issued.AccessToken == "" {
				t.Error("token response carries no access token")
			}
		})
	}
}

// A code passes through the browser, so someone may hold one without its
// verifier. Presenting it must not end the grant, and must not spend the
// record that catches a replay by someone who holds both.
func TestCodeReplayThatCouldNotRedeemRevokesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(form url.Values)
	}{
		{name: "no verifier", edit: func(form url.Values) { form.Del("code_verifier") }},
		{name: "wrong verifier", edit: func(form url.Values) { form.Set("code_verifier", strings.Repeat("b", 43)) }},
		{name: "another client", edit: func(form url.Values) { form.Set("client_id", "https://other.example.com/client") }},
		{name: "another redirect uri", edit: func(form url.Values) { form.Set("redirect_uri", loopbackCB) }},
		{name: "another resource", edit: func(form url.Values) { form.Set("resource", origin+"/mcp/other") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			code := f.authorize(t)
			issued := f.redeem(t, f.codeForm(code))

			replay := f.codeForm(code)
			tc.edit(replay)
			rec := f.post(TokenPath, replay, false)
			if errCode := oauthError(t, rec); rec.Code != http.StatusBadRequest || errCode != "invalid_grant" {
				t.Fatalf("replay = %d %s, want 400 invalid_grant", rec.Code, errCode)
			}
			if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource); err != nil {
				t.Errorf("a replay that could not redeem the code revoked its tokens: %v", err)
			}

			f.post(TokenPath, f.codeForm(code), false)
			if _, err := f.tokens.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
				t.Errorf("access token survived a complete replay after a partial one: %v", err)
			}
		})
	}
}

// A code replay after the client has refreshed still revokes every token the
// grant produced, including the rotated pair.
func TestCodeReplayRevokesRotatedTokens(t *testing.T) {
	f := newFixture(t)
	code := f.authorize(t)
	issued := f.redeem(t, f.codeForm(code))
	refreshed := f.redeem(t, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
	})

	if rec := f.post(TokenPath, f.codeForm(code), false); rec.Code != http.StatusBadRequest {
		t.Fatalf("replay = %d, want 400", rec.Code)
	}
	if _, err := f.tokens.Verify(t.Context(), refreshed.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("rotated access token survived a code replay: %v", err)
	}
	rec := f.post(TokenPath, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {refreshed.RefreshToken},
	}, false)
	if errCode := oauthError(t, rec); errCode != "invalid_grant" {
		t.Errorf("rotated refresh token survived a code replay: %d %s", rec.Code, errCode)
	}
}

// A refresh token stolen and redeemed first leaves the rightful client holding
// a rotated one. Its presentation revokes the thief's lineage along with
// everything else the grant produced.
func TestRefreshReuseRevokesRotatedTokens(t *testing.T) {
	f := newFixture(t)
	issued := f.redeem(t, f.codeForm(f.authorize(t)))
	reuse := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
	}
	stolen := f.redeem(t, reuse)
	rotated := f.redeem(t, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {stolen.RefreshToken},
	})

	rec := f.post(TokenPath, reuse, false)
	if errCode := oauthError(t, rec); rec.Code != http.StatusBadRequest || errCode != "invalid_grant" {
		t.Fatalf("reuse = %d %s, want 400 invalid_grant", rec.Code, errCode)
	}
	if _, err := f.tokens.Verify(t.Context(), rotated.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("the thief's access token survived reuse: %v", err)
	}
	rec = f.post(TokenPath, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {rotated.RefreshToken},
	}, false)
	if errCode := oauthError(t, rec); errCode != "invalid_grant" {
		t.Errorf("the thief's refresh token survived reuse: %d %s", rec.Code, errCode)
	}
}

// Tailgate has no scopes, so a client that asks for some, at authorization or
// at refresh, gets the same grant it would without them and a token response
// that names none (RFC 6749 section 3.3 lets a server ignore the parameter).
func TestScopeParameterIsIgnored(t *testing.T) {
	f := newFixture(t)
	query := f.authorizeQuery()
	query.Set("scope", "openid email admin")
	request := f.consent(t, query)
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	issued := f.redeem(t, f.codeForm(redirectQuery(t, rec, callback).Get("code")))
	if issued.Scope != "" {
		t.Errorf("token response names scope %q", issued.Scope)
	}

	refreshed := f.redeem(t, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {f.clientID},
		"refresh_token": {issued.RefreshToken},
		"scope":         {"anything"},
	})
	if refreshed.Scope != "" {
		t.Errorf("refresh response names scope %q", refreshed.Scope)
	}
	id, err := f.tokens.Verify(t.Context(), refreshed.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, ok := id.Claims["scope"]; ok {
		t.Errorf("identity carries a scope claim: %v", id.Claims)
	}
}

func TestMetadata(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{MetadataPath, MetadataPath + "/mcp/docs"} {
		t.Run(path, func(t *testing.T) {
			rec := f.get(path, nil, false)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			want := map[string]any{
				"issuer":                                         origin,
				"authorization_endpoint":                         origin + AuthorizePath,
				"token_endpoint":                                 origin + TokenPath,
				"response_types_supported":                       []any{"code"},
				"grant_types_supported":                          []any{"authorization_code", "refresh_token"},
				"token_endpoint_auth_methods_supported":          []any{"none"},
				"code_challenge_methods_supported":               []any{"S256"},
				"resource_indicators_supported":                  true,
				"client_id_metadata_document_supported":          true,
				"authorization_response_iss_parameter_supported": true,
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("metadata mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestHandles(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		path string
		want bool
	}{
		{path: AuthorizePath, want: true},
		{path: PasskeyFailurePath, want: true},
		{path: TokenPath, want: true},
		{path: MetadataPath, want: true},
		{path: "/.well-known/openid-configuration"},
		{path: GrantsPath, want: true},
		{path: EnrollPath, want: true},
		{path: MetadataPath + "/mcp/docs", want: true},
		{path: MetadataPath + "/mcp/other", want: true},
		{path: "/.well-known/openid-configuration/mcp/other"},
		{path: MetadataPath + "/mcp/missing"},
		{path: MetadataPath + "/mcp/"},
		{path: "/register"},
		{path: "/mcp/docs"},
		{path: "/"},
		{path: AuthorizePath + "/"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			if got := f.server.Handles(tc.path); got != tc.want {
				t.Errorf("Handles(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestMethodsRefused(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name   string
		method string
		path   string
		allow  string
	}{
		{name: "put authorize", method: http.MethodPut, path: AuthorizePath, allow: "GET, POST"},
		{name: "get token", method: http.MethodGet, path: TokenPath, allow: "POST"},
		{name: "post metadata", method: http.MethodPost, path: MetadataPath, allow: "GET, HEAD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, onTailnet(httptest.NewRequest(tc.method, tc.path, nil)))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405", rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != tc.allow {
				t.Errorf("Allow = %q, want %q", got, tc.allow)
			}
		})
	}
}

func TestEscapedPathRefused(t *testing.T) {
	f := newFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/%61uthorize", nil)
	if req.URL.Path != AuthorizePath || req.URL.EscapedPath() == AuthorizePath {
		t.Fatalf("request path decodes to %q with escaped form %q", req.URL.Path, req.URL.EscapedPath())
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, onTailnet(req))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestNewRequiresCollaborators(t *testing.T) {
	urls, err := resource.NewURLs(testFQDN, 443)
	if err != nil {
		t.Fatal(err)
	}
	complete := Options{
		Resources:   urls,
		Tokens:      auth.NewTokens(),
		Identify:    (&fakeIdentify{}).identify,
		Member:      (&fakeIdentify{}).member,
		Clients:     cimd.NewFetcher(http.DefaultClient),
		HasUpstream: func(string) bool { return true },
		Authorize:   (&fakePolicy{}).authorize,
	}
	for _, tc := range []struct {
		name string
		edit func(o *Options)
	}{
		{name: "resources", edit: func(o *Options) { o.Resources = nil }},
		{name: "tokens", edit: func(o *Options) { o.Tokens = nil }},
		{name: "identify", edit: func(o *Options) { o.Identify = nil }},
		{name: "membership check", edit: func(o *Options) { o.Member = nil }},
		{name: "clients", edit: func(o *Options) { o.Clients = nil }},
		{name: "upstream check", edit: func(o *Options) { o.HasUpstream = nil }},
		{name: "policy check", edit: func(o *Options) { o.Authorize = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := complete
			tc.edit(&opts)
			if _, err := New(opts); err == nil {
				t.Error("New accepted incomplete options")
			}
		})
	}
	if _, err := New(complete); err != nil {
		t.Errorf("New refused complete options: %v", err)
	}
}

func TestResolveRedirectURI(t *testing.T) {
	registered := []string{callback, loopbackCB, "http://localhost:3000/cb?app=1"}
	for _, tc := range []struct {
		name      string
		requested string
		want      string
		ok        bool
	}{
		{name: "exact match", requested: callback, want: callback, ok: true},
		{name: "loopback any port", requested: "http://127.0.0.1:61234/cb", want: "http://127.0.0.1:61234/cb", ok: true},
		{name: "localhost port change keeps query", requested: "http://localhost:4000/cb?app=1", want: "http://localhost:4000/cb?app=1", ok: true},
		{name: "loopback path differs", requested: "http://127.0.0.1:61234/other"},
		{name: "loopback host differs", requested: "http://localhost:61234/cb"},
		{name: "loopback query differs", requested: "http://localhost:4000/cb?app=2"},
		{name: "loopback with userinfo", requested: "http://user@127.0.0.1:61234/cb"},
		{name: "loopback scheme case differs", requested: "HTTP://127.0.0.1:61234/cb"},
		{name: "loopback path escape differs", requested: "http://127.0.0.1:61234/%63b"},
		{name: "loopback empty query added", requested: "http://127.0.0.1:61234/cb?"},
		{name: "loopback empty fragment added", requested: "http://127.0.0.1:61234/cb#"},
		{name: "https port change", requested: "https://client.example.com:8443/callback"},
		{name: "trailing slash", requested: callback + "/"},
		{name: "case differs", requested: "https://client.example.com/Callback"},
		{name: "omitted with several registered"},
		{name: "not registered", requested: "https://attacker.example.com/callback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := resolveRedirectURI(tc.requested, registered)
			if ok != tc.ok || got != tc.want {
				t.Errorf("resolveRedirectURI(%q) = %q, %v, want %q, %v", tc.requested, got, ok, tc.want, tc.ok)
			}
		})
	}
	if got, ok := resolveRedirectURI("", []string{callback}); !ok || got != callback {
		t.Errorf("omitted redirect_uri with one registered = %q, %v", got, ok)
	}
}

func TestPKCE(t *testing.T) {
	for _, tc := range []struct {
		name      string
		challenge string
		verifier  string
		want      bool
	}{
		{name: "matching pair", challenge: challenge, verifier: verifier, want: true},
		{name: "longest verifier", challenge: s256(strings.Repeat("z", 128)), verifier: strings.Repeat("z", 128), want: true},
		{name: "wrong verifier", challenge: challenge, verifier: strings.Repeat("a", 43)},
		{name: "verifier too short", challenge: s256("short"), verifier: "short"},
		{name: "verifier too long", challenge: s256(strings.Repeat("z", 129)), verifier: strings.Repeat("z", 129)},
		{name: "verifier with reserved characters", challenge: s256(strings.Repeat("a", 42) + "+"), verifier: strings.Repeat("a", 42) + "+"},
		{name: "empty verifier", challenge: challenge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := verifyPKCE(tc.challenge, tc.verifier); got != tc.want {
				t.Errorf("verifyPKCE = %v, want %v", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name      string
		challenge string
		want      bool
	}{
		{name: "s256 digest", challenge: challenge, want: true},
		{name: "too short", challenge: strings.Repeat("a", 42)},
		{name: "too long", challenge: strings.Repeat("a", 44)},
		{name: "padded base64", challenge: strings.Repeat("a", 42) + "="},
		{name: "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validCodeChallenge(tc.challenge); got != tc.want {
				t.Errorf("validCodeChallenge(%q) = %v, want %v", tc.challenge, got, tc.want)
			}
		})
	}
}

func TestTableBoundsAndExpiry(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	table := newTable[string](2, time.Minute, clock.Now)

	a, ok := table.put("a")
	if !ok {
		t.Fatal("put refused an empty table")
	}
	if _, ok := table.put("b"); !ok {
		t.Fatal("put refused a table with room")
	}
	if _, ok := table.put("c"); ok {
		t.Error("put accepted a full table of live entries")
	}
	clock.Advance(time.Minute)
	if _, ok := table.put("c"); !ok {
		t.Error("put refused after every entry expired")
	}
	if _, ok := table.take(a); ok {
		t.Error("take returned an expired entry")
	}
	if table.len() != 1 {
		t.Errorf("table holds %d entries, want 1", table.len())
	}
	if _, ok := table.take("never"); ok {
		t.Error("take returned an unknown handle")
	}
}

func TestLogValueKeepsOneLine(t *testing.T) {
	got := logValue("https://client.example.com/a\r\n{\"level\":\"INFO\",\"msg\":\"forged\"}")
	if want := `https://client.example.com/a{"level":"INFO","msg":"forged"}`; got != want {
		t.Errorf("logValue = %q, want %q", got, want)
	}
}
