package router

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/proxy/httptransport"
)

// issueFor mints a real token for subject on upstream and allows the subject
// there, for the tests that need a grant something can revoke.
func (h *harness) issueFor(t *testing.T, tokens *auth.Tokens, subject, upstream string) auth.Issued {
	t.Helper()
	issued, err := tokens.Issue(auth.Grant{
		Identity: auth.Identity{Subject: subject},
		ClientID: "https://client.example.com/oauth/client",
		Resource: h.urls.ResourceURL(upstream),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	h.authorizer.mu.Lock()
	h.authorizer.allow[subject+"@"+upstream] = true
	h.authorizer.mu.Unlock()
	return issued
}

// TestRevocationEndsAnOpenStream holds an SSE response open across the
// revocation of the grant that opened it. The token was live when the request
// arrived, so only the revocation reaching the request in flight can end it.
func TestRevocationEndsAnOpenStream(t *testing.T) {
	upstreamDone := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: event %d\n\n", i); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	tokens := auth.NewTokens()
	h := newHarness(t, func(o *Options) {
		o.Verifier = tokens
		o.Upstreams[0].Transport = httptransport.New(target, slog.New(slog.DiscardHandler))
	})
	issued := h.issueFor(t, tokens, "42", httpUpstream)
	bystander := h.issueFor(t, tokens, "42", httpUpstream)
	front := httptest.NewServer(Server(h.router).Handler)
	defer front.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL+"/mcp/"+httpUpstream, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+issued.AccessToken)
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	lines := bufio.NewScanner(resp.Body)
	if !lines.Scan() || !strings.HasPrefix(lines.Text(), "data:") {
		t.Fatalf("first line = %q, want an event", lines.Text())
	}

	// Another grant of the same person leaves the stream alone.
	if err := tokens.RevokeGrant(bystander.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	for seen := 0; seen < 2; {
		if !lines.Scan() {
			t.Fatalf("stream ended on another grant's revocation: %v", lines.Err())
		}
		if strings.HasPrefix(lines.Text(), "data:") {
			seen++
		}
	}

	if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	// The upstream emits every 50ms, so at most the event already on its way
	// when the grant was revoked can still arrive.
	ended := make(chan int, 1)
	go func() {
		late := 0
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "data:") {
				late++
			}
		}
		ended <- late
	}()
	select {
	case late := <-ended:
		if late > 1 {
			t.Errorf("%d events were delivered after the revocation", late)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream is still open after its grant was revoked")
	}
	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream request is still running after its grant was revoked")
	}
}

// TestRevocationBeforeTheResponseAnswersUnauthorized covers a request the
// upstream had not answered when its grant was revoked. The transport sees
// only a canceled context and writes nothing, which the caller must not
// receive as a success.
func TestRevocationBeforeTheResponseAnswersUnauthorized(t *testing.T) {
	tokens := auth.NewTokens()
	h := newHarness(t, func(o *Options) { o.Verifier = tokens })
	issued := h.issueFor(t, tokens, "42", httpUpstream)

	h.httpUp.handler = func(_ http.ResponseWriter, r *http.Request) {
		if err := tokens.RevokeGrant(issued.GrantID()); err != nil {
			t.Errorf("RevokeGrant: %v", err)
		}
		select {
		case <-r.Context().Done():
			if cause := context.Cause(r.Context()); !errors.Is(cause, auth.ErrGrantRevoked) {
				t.Errorf("cause = %v, want auth.ErrGrantRevoked", cause)
			}
		case <-time.After(5 * time.Second):
			t.Error("the request is still running after its grant was revoked")
		}
	}

	resp := h.serve(post("/mcp/"+httpUpstream, issued.AccessToken))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if challenge := resp.Header.Get("WWW-Authenticate"); !strings.Contains(challenge, `error="invalid_token"`) {
		t.Errorf("WWW-Authenticate = %q, want an invalid_token challenge", challenge)
	}
	decisions := h.audit.decisions()
	want := auditRecord{Level: "WARN", Outcome: "deny", Subject: "42", Upstream: httpUpstream, Reason: ReasonInvalidToken}
	if diff := cmp.Diff(want, decisions[len(decisions)-1]); diff != "" {
		t.Errorf("audit mismatch (-want +got):\n%s", diff)
	}
}

// countingVerifier counts the holds it has handed out and not had released.
type countingVerifier struct {
	*fakeVerifier
	admitted atomic.Int64
	held     atomic.Int64
}

func (v *countingVerifier) Hold(ctx context.Context, token, res string) (context.Context, auth.Identity, func(), error) {
	ctx, id, _, err := v.fakeVerifier.Hold(ctx, token, res)
	if err != nil {
		return nil, auth.Identity{}, nil, err
	}
	v.admitted.Add(1)
	v.held.Add(1)
	return ctx, id, func() { v.held.Add(-1) }, nil
}

// TestGrantHoldIsReleasedHoweverTheRequestEnds walks the ways a request leaves
// the router once its token has verified. A hold that outlives its request
// stays registered against the grant until the process exits.
func TestGrantHoldIsReleasedHoweverTheRequestEnds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		request  func() *http.Request
		handler  http.HandlerFunc
		status   int
		admitted int64
	}{
		{
			name:     "dispatched",
			request:  func() *http.Request { return post("/mcp/"+httpUpstream, "good") },
			status:   http.StatusOK,
			admitted: 1,
		},
		{
			name:    "token refused",
			request: func() *http.Request { return post("/mcp/"+httpUpstream, "bad") },
			status:  http.StatusUnauthorized,
		},
		{
			name:     "refused by policy",
			request:  func() *http.Request { return post("/mcp/"+stdioUpstream, "good") },
			status:   http.StatusForbidden,
			admitted: 1,
		},
		{
			name: "refused for its body",
			request: func() *http.Request {
				req := httptest.NewRequest(http.MethodPost, "/mcp/"+httpUpstream, strings.NewReader(strings.Repeat("a", 2*DefaultMaxBodyBytes)))
				req.Header.Set("Authorization", "Bearer good")
				return req
			},
			status:   http.StatusRequestEntityTooLarge,
			admitted: 1,
		},
		{
			name:     "transport panicked",
			request:  func() *http.Request { return post("/mcp/"+httpUpstream, "good") },
			handler:  func(http.ResponseWriter, *http.Request) { panic("upstream exploded") },
			status:   http.StatusInternalServerError,
			admitted: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := &countingVerifier{}
			h := newHarness(t, func(o *Options) {
				verifier.fakeVerifier = o.Verifier.(*fakeVerifier)
				o.Verifier = verifier
			})
			h.grant("good", "42", "user@example.com", httpUpstream)
			h.httpUp.handler = tc.handler

			if resp := h.serve(tc.request()); resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if got := verifier.admitted.Load(); got != tc.admitted {
				t.Errorf("requests admitted = %d, want %d", got, tc.admitted)
			}
			if got := verifier.held.Load(); got != 0 {
				t.Errorf("holds left behind = %d, want 0", got)
			}
		})
	}
}
