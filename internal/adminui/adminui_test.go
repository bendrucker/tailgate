package adminui

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
)

var started = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

func newStatus() Status {
	return Status{
		Version: "v0.3.0", FQDN: "tailgate.example.ts.net", Port: 443, Consent: config.IdentityTailnet,
		Started: started, Persistent: true,
		Reload:    &Reload{At: started.Add(time.Hour), Err: "reload: admin changed, which takes a restart to apply"},
		Upstreams: []Upstream{{Name: "sqlite", Transport: "http", Target: "/run/sqlite.sock /mcp", Check: Check{OK: true, Detail: "connected in 1ms"}}},
	}
}

const grantID = "grant-1"

type fakeGrants struct {
	revoked []string
	err     error
}

func (f *fakeGrants) Grants(subject string) []auth.GrantInfo {
	if subject != "42" || slices.Contains(f.revoked, grantID) {
		return nil
	}
	return []auth.GrantInfo{{ID: grantID, ClientID: "https://claude.ai/oauth/mcp-oauth-client-metadata", Resource: "https://tailgate.example.ts.net/mcp/sqlite", Name: "Work", Approved: started, Refreshed: started, Expires: started.Add(time.Hour)}}
}

func (f *fakeGrants) RevokeGrant(id string) error {
	f.revoked = append(f.revoked, id)
	return f.err
}

func newOptions(identity auth.Identity, err error) Options {
	return Options{
		Users: func(context.Context) []User {
			return []User{{Subject: "42", Login: "you@example.com", Name: "You", Passkeys: 1, Grants: 1}}
		},
		Grants:     &fakeGrants{},
		UpstreamOf: func(res string) string { return strings.TrimPrefix(res, "https://tailgate.example.ts.net/mcp/") },
		FQDN:       "tailgate.example.ts.net",
		Origin:     "https://tailgate.example.ts.net:8080",
		Identify:   func(context.Context, netip.AddrPort) (auth.Identity, error) { return identity, err },
		Admits:     (&config.Admin{People: []string{"you@example.com"}}).Admits,
		Status:     func(context.Context) Status { return newStatus() },
		Logger:     slog.New(slog.DiscardHandler),
	}
}

func TestAdmit(t *testing.T) {
	you := auth.Identity{Subject: "42", Email: "You@Example.com", Claims: map[string]any{"name": "You"}}
	for _, tc := range []struct {
		name     string
		remote   string
		identity auth.Identity
		err      error
		path     string
		want     int
		body     string
	}{
		{name: "a listed login sees the page", remote: "100.64.0.1:1234", identity: you, path: "/", want: http.StatusOK, body: `href="/users/42"`},
		{name: "a listed login sees a user's grants", remote: "100.64.0.1:1234", identity: you, path: "/users/42", want: http.StatusOK, body: `value="grant-1"`},
		{name: "a grant's name leads its client", remote: "100.64.0.1:1234", identity: you, path: "/users/42", want: http.StatusOK, body: `<strong>Work</strong><small>claude.ai</small>`},
		{name: "an unknown user is not found", remote: "100.64.0.1:1234", identity: you, path: "/users/7", want: http.StatusNotFound},
		{name: "a listed login gets the stylesheet", remote: "100.64.0.1:1234", identity: you, path: "/static/console.css", want: http.StatusOK, body: "mark.ok"},
		{name: "an unlisted login is refused", remote: "100.64.0.1:1234", identity: auth.Identity{Subject: "7", Email: "other@example.com"}, path: "/", want: http.StatusForbidden, body: "not in admin.people"},
		{name: "an unlisted login gets no stylesheet", remote: "100.64.0.1:1234", identity: auth.Identity{Subject: "7", Email: "other@example.com"}, path: "/static/console.css", want: http.StatusForbidden},
		{name: "an unidentified peer is refused", remote: "100.64.0.1:1234", err: &auth.UnidentifiedError{Reason: "tagged"}, path: "/", want: http.StatusForbidden},
		{name: "a connection with no peer address is refused", remote: "", identity: you, path: "/", want: http.StatusForbidden},
		{name: "an unknown path is not found", remote: "100.64.0.1:1234", identity: you, path: "/config", want: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.remote
			rec := httptest.NewRecorder()
			Handler(newOptions(tc.identity, tc.err)).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), tc.body) {
				t.Errorf("body lacks %q:\n%s", tc.body, rec.Body)
			}
			if csp := rec.Header().Get("Content-Security-Policy"); tc.want == http.StatusOK && !strings.Contains(csp, "default-src 'none'") {
				t.Errorf("Content-Security-Policy = %q", csp)
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	you := auth.Identity{Subject: "42", Email: "you@example.com"}
	origin := "https://tailgate.example.ts.net:8080"
	for _, tc := range []struct {
		name     string
		origin   string
		subject  string
		grant    string
		err      error
		want     int
		revoked  []string
		location string
	}{
		{name: "a form from the console", origin: origin, subject: "42", grant: grantID, want: http.StatusSeeOther, revoked: []string{grantID}, location: "/users/42"},
		{name: "a form from another site", origin: "https://evil.example", subject: "42", grant: grantID, want: http.StatusForbidden},
		{name: "a form with no origin", subject: "42", grant: grantID, want: http.StatusForbidden},
		{name: "another user's grant", origin: origin, subject: "7", grant: grantID, want: http.StatusNotFound},
		{name: "an unknown grant", origin: origin, subject: "42", grant: "grant-2", want: http.StatusNotFound},
		{name: "a revocation that is not saved", origin: origin, subject: "42", grant: grantID, err: errors.New("disk full"), want: http.StatusInternalServerError, revoked: []string{grantID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := newOptions(you, nil)
			grants := &fakeGrants{err: tc.err}
			opts.Grants = grants
			req := httptest.NewRequest(http.MethodPost, origin+"/users/"+tc.subject+"/revoke", strings.NewReader(url.Values{"grant": {tc.grant}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			req.RemoteAddr = "100.64.0.1:1234"
			rec := httptest.NewRecorder()
			Handler(opts).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if !slices.Equal(grants.revoked, tc.revoked) {
				t.Errorf("revoked %v, want %v", grants.revoked, tc.revoked)
			}
			if got := rec.Header().Get("Location"); got != tc.location {
				t.Errorf("Location = %q, want %q", got, tc.location)
			}
		})
	}
}

func TestProbe(t *testing.T) {
	listening, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listening.Close() })
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()
	dir, err := os.MkdirTemp("", "tg") //nolint:usetesting // t.TempDir on macOS is longer than a socket address holds.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "up.sock")
	unixListening, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unixListening.Close() })

	httpUpstream := func(host, socket string) config.Upstream {
		return config.Upstream{Name: "up", Transport: config.TransportHTTP, URL: &url.URL{Scheme: "http", Host: host, Path: "/mcp"}, Socket: socket}
	}
	for _, tc := range []struct {
		name     string
		upstream config.Upstream
		ok       bool
	}{
		{name: "a listening tcp upstream", upstream: httpUpstream(listening.Addr().String(), ""), ok: true},
		{name: "a closed tcp port", upstream: httpUpstream(closedAddr, "")},
		{name: "a listening socket", upstream: httpUpstream("localhost", socket), ok: true},
		{name: "a missing socket", upstream: httpUpstream("localhost", filepath.Join(dir, "gone.sock"))},
		{name: "a stdio command on the path", upstream: config.Upstream{Transport: config.TransportStdio, Command: "sh"}, ok: true},
		{name: "a stdio command that is missing", upstream: config.Upstream{Transport: config.TransportStdio, Command: "tailgate-no-such-command"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Probe(t.Context(), []config.Upstream{tc.upstream})[0]
			if got.OK != tc.ok || got.Detail == "" {
				t.Errorf("Probe = %+v, want OK %v with a detail", got, tc.ok)
			}
		})
	}
}

func TestAgo(t *testing.T) {
	now := started.Add(72 * time.Hour)
	for _, tc := range []struct {
		name string
		then time.Time
		want string
	}{
		{name: "seconds", then: now.Add(-42 * time.Second), want: "42s"},
		{name: "minutes", then: now.Add(-(5*time.Minute + 20*time.Second)), want: "5m"},
		{name: "hours", then: now.Add(-(3*time.Hour + 10*time.Minute)), want: "3h 10m"},
		{name: "whole hours", then: now.Add(-3 * time.Hour), want: "3h"},
		{name: "days", then: started, want: "2026-12-30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ago(now, tc.then); got != tc.want {
				t.Errorf("ago = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWhen(t *testing.T) {
	now := started.Add(72 * time.Hour)
	for _, tc := range []struct {
		name string
		then time.Time
		want string
	}{
		{name: "within two days", then: now.Add(-3 * time.Hour), want: "3h ago"},
		{name: "past two days", then: started, want: "on 2026-12-30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := when(now, tc.then); got != tc.want {
				t.Errorf("when = %q, want %q", got, tc.want)
			}
		})
	}
}
