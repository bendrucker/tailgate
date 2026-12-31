package router

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
)

func TestMissingCredentialGetsBareChallenge(t *testing.T) {
	h := newHarness(t)

	resp := h.serve(post("/mcp/"+httpUpstream, ""))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	want := `Bearer resource_metadata="https://` + testFQDN + `/.well-known/oauth-protected-resource/mcp/` + httpUpstream + `"`
	if got := resp.Header.Get("WWW-Authenticate"); got != want {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
	if h.httpUp.count() != 0 {
		t.Error("unauthenticated request reached the transport")
	}
	if got := h.verifier.audiences(); len(got) != 0 {
		t.Errorf("verifier was called with %v, want no call for a missing credential", got)
	}
	wantAudit := []auditRecord{{
		Level:    slog.LevelWarn.String(),
		Outcome:  audit.OutcomeDeny,
		Upstream: httpUpstream,
		Reason:   ReasonNoToken,
	}}
	if diff := cmp.Diff(wantAudit, h.audit.decisions()); diff != "" {
		t.Errorf("audit mismatch (-want +got):\n%s", diff)
	}
}

func TestAuthorizationHeaderParsing(t *testing.T) {
	bearer := `Bearer resource_metadata="https://` + testFQDN + `/.well-known/oauth-protected-resource/mcp/` + httpUpstream + `"`

	for _, tc := range []struct {
		name      string
		headers   []string
		status    int
		challenge string
	}{
		{
			name:    "lowercase bearer scheme",
			headers: []string{"bearer good"},
			status:  http.StatusOK,
		},
		{
			name:      "basic scheme",
			headers:   []string{"Basic dXNlcjpwYXNz"},
			status:    http.StatusUnauthorized,
			challenge: bearer + `, error="invalid_request"`,
		},
		{
			name:      "scheme without a credential",
			headers:   []string{"Bearer"},
			status:    http.StatusUnauthorized,
			challenge: bearer + `, error="invalid_request"`,
		},
		{
			name:      "blank credential",
			headers:   []string{"Bearer    "},
			status:    http.StatusUnauthorized,
			challenge: bearer + `, error="invalid_request"`,
		},
		{
			name:      "repeated authorization headers",
			headers:   []string{"Bearer good", "Bearer other"},
			status:    http.StatusUnauthorized,
			challenge: bearer + `, error="invalid_request"`,
		},
		{
			name:      "unknown token",
			headers:   []string{"Bearer nope"},
			status:    http.StatusUnauthorized,
			challenge: bearer + `, error="invalid_token"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			req := post("/mcp/"+httpUpstream, "")
			for _, value := range tc.headers {
				req.Header.Add("Authorization", value)
			}
			resp := h.serve(req)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != tc.challenge {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.challenge)
			}
			if tc.status != http.StatusOK && h.httpUp.count() != 0 {
				t.Error("refused request reached the transport")
			}
		})
	}
}

func TestInvalidTokenIsAudited(t *testing.T) {
	h := newHarness(t)

	if resp := h.serve(post("/mcp/"+httpUpstream, "forged")); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	want := []auditRecord{{
		Level:    slog.LevelWarn.String(),
		Outcome:  audit.OutcomeDeny,
		Upstream: httpUpstream,
		Reason:   ReasonInvalidToken,
	}}
	if diff := cmp.Diff(want, h.audit.decisions()); diff != "" {
		t.Errorf("audit mismatch (-want +got):\n%s", diff)
	}
}

// Every way a token can fail reaches the log as its own reason and the caller
// as the same answer, which would otherwise say whether a token was ever real.
func TestRefusedTokensDifferOnlyInTheLog(t *testing.T) {
	type answer struct {
		Status int
		Header http.Header
		Body   string
	}
	var first *answer
	for _, tc := range []struct {
		name     string
		upstream string
		// spoil makes the issued token fail and returns what to present.
		spoil  func(clock *sharedClock, tokens *auth.Tokens, issued auth.Issued) string
		reason string
	}{
		{
			name:     "never issued",
			upstream: httpUpstream,
			spoil:    func(*sharedClock, *auth.Tokens, auth.Issued) string { return "forged" },
			reason:   ReasonUnknownToken,
		},
		{
			name:     "malformed",
			upstream: httpUpstream,
			spoil:    func(*sharedClock, *auth.Tokens, auth.Issued) string { return "for,ged" },
			reason:   ReasonMalformedToken,
		},
		{
			name:     "expired",
			upstream: httpUpstream,
			spoil: func(clock *sharedClock, _ *auth.Tokens, issued auth.Issued) string {
				clock.Advance(auth.DefaultAccessTokenTTL)
				return issued.AccessToken
			},
			reason: ReasonTokenExpired,
		},
		{
			name:     "revoked",
			upstream: httpUpstream,
			spoil: func(_ *sharedClock, tokens *auth.Tokens, issued auth.Issued) string {
				_ = tokens.RevokeGrant(issued.GrantID())
				return issued.AccessToken
			},
			reason: ReasonGrantRevoked,
		},
		{
			name:     "issued for another upstream",
			upstream: stdioUpstream,
			spoil:    func(_ *sharedClock, _ *auth.Tokens, issued auth.Issued) string { return issued.AccessToken },
			reason:   ReasonWrongUpstream,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &sharedClock{now: time.Unix(1_800_000_000, 0)}
			tokens := auth.NewTokens(auth.WithClock(clock.Now))
			h := newHarness(t, func(o *Options) { o.Verifier = tokens })
			issued := h.issue(t, tokens)

			resp := h.serve(post("/mcp/"+tc.upstream, tc.spoil(clock, tokens, issued)))
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			// The challenge names the upstream the caller itself asked for.
			challenge := strings.ReplaceAll(resp.Header.Get("WWW-Authenticate"), tc.upstream, "")
			resp.Header.Set("WWW-Authenticate", challenge)
			got := &answer{Status: resp.StatusCode, Header: resp.Header, Body: string(body)}
			if first == nil {
				first = got
			}
			if got.Status != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", got.Status)
			}
			if diff := cmp.Diff(first, got); diff != "" {
				t.Errorf("the answer tells this refusal from the first (-first +got):\n%s", diff)
			}

			want := []auditRecord{{Level: "WARN", Outcome: audit.OutcomeDeny, Upstream: tc.upstream, Reason: tc.reason}}
			if diff := cmp.Diff(want, h.audit.decisions()); diff != "" {
				t.Errorf("audit mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestVerifierOutageIsUnavailableWithoutChallenge(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "issuer unreachable", err: auth.ErrUnavailable},
		{name: "wrapped unavailable", err: fmt.Errorf("%w: token store unavailable", auth.ErrUnavailable)},
		{name: "unclassified verifier failure", err: errors.New("boom")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)
			h.verifier.err = tc.err

			resp := h.serve(post("/mcp/"+httpUpstream, "good"))
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503", resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "" {
				t.Errorf("WWW-Authenticate = %q, want none: an outage must not ask the client to re-authenticate", got)
			}
			if h.httpUp.count() != 0 {
				t.Error("request reached the transport while verification was unavailable")
			}
			want := []auditRecord{{
				Level:    slog.LevelWarn.String(),
				Outcome:  audit.OutcomeDeny,
				Upstream: httpUpstream,
				Reason:   ReasonVerifierUnavailable,
			}}
			if diff := cmp.Diff(want, h.audit.decisions()); diff != "" {
				t.Errorf("audit mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
