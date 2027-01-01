package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
	"github.com/bendrucker/tailgate/internal/cimd"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/resource"
)

type fakeServed struct {
	name        string
	steps       *recorder
	shutdownErr error
}

func (s *fakeServed) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Served-By", s.name)
	w.WriteHeader(http.StatusOK)
}

func (s *fakeServed) HasUpstream(name string) bool { return name == s.name }

func (s *fakeServed) Authorize(id auth.Identity, upstream string) auth.Decision {
	return auth.Decision{Identity: id, Upstream: upstream, Allow: upstream == s.name}
}

func (s *fakeServed) Shutdown(context.Context) error {
	s.steps.record(s.name + " shutdown")
	return s.shutdownErr
}

func (s *fakeServed) Close() error {
	s.steps.record(s.name + " close")
	return nil
}

// writeConfig writes a loadable config naming one HTTP upstream and one
// allowed subject, with the owner-only mode Load insists on.
func writeConfig(t *testing.T, path, hostname, upstreamURL, subject string) {
	t.Helper()
	raw := fmt.Sprintf(`{
  "node": {"hostname": %q, "port": 443},
  "upstreams": [{"name": %q, "transport": "http", "url": %q}],
  "policy": [{"upstream": %q, "allow": [{"sub": %q}]}],
}`, hostname, testUpstream, upstreamURL, testUpstream, subject)
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func servedBy(t *testing.T, routes *reloader) string {
	t.Helper()
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	return rec.Header().Get("Served-By")
}

// fakeReloader builds a reloader over fake routers, each named for the order
// build produced it, and returns it with the teardown recorder.
func fakeReloader(t *testing.T, path string, buildErr func(n int) error) (*reloader, *recorder) {
	t.Helper()
	writeConfig(t, path, "tailgate", "http://127.0.0.1:9000/mcp", "1")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	steps := &recorder{}
	builds := 0
	routes := newReloader(path, cfg, nil, discardLogger())
	if err := routes.start(cfg, func(*config.Config) (served, error) {
		builds++
		if err := buildErr(builds); err != nil {
			return nil, err
		}
		return &fakeServed{name: fmt.Sprintf("router-%d", builds), steps: steps}, nil
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	return routes, steps
}

func TestReloadSwapsAndRetires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	routes, steps := fakeReloader(t, path, func(int) error { return nil })

	if got := servedBy(t, routes); got != "router-1" {
		t.Fatalf("served by %q before any reload, want router-1", got)
	}
	if !routes.HasUpstream("router-1") || routes.HasUpstream("router-2") {
		t.Error("HasUpstream does not reflect the first router")
	}
	caller := auth.Identity{Subject: "1"}
	if !routes.Authorize(caller, "router-1").Allow || routes.Authorize(caller, "router-2").Allow {
		t.Error("Authorize does not reflect the first router's policy")
	}

	if routes.LastReload() != nil {
		t.Error("LastReload reports a reload before any ran")
	}
	first := routes.Config()
	if err := routes.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if last := routes.LastReload(); last == nil || last.Err != nil {
		t.Errorf("LastReload = %+v, want an applied reload", last)
	}
	if routes.Config() == first {
		t.Error("Config is still the configuration the process started with")
	}
	if got := servedBy(t, routes); got != "router-2" {
		t.Errorf("served by %q after the reload, want router-2", got)
	}
	if routes.HasUpstream("router-1") || !routes.HasUpstream("router-2") {
		t.Error("HasUpstream does not reflect the reloaded router")
	}
	if routes.Authorize(caller, "router-1").Allow || !routes.Authorize(caller, "router-2").Allow {
		t.Error("Authorize does not reflect the reloaded router's policy")
	}

	// The replaced router drains in the background alongside the current
	// one, and each is shut down before it is closed.
	if err := routes.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := routes.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	recorded := steps.recorded()
	want := []string{"router-1 close", "router-1 shutdown", "router-2 close", "router-2 shutdown"}
	if diff := cmp.Diff(want, slices.Sorted(slices.Values(recorded))); diff != "" {
		t.Errorf("teardown steps differ:\n%s", diff)
	}
	for _, name := range []string{"router-1", "router-2"} {
		if slices.Index(recorded, name+" shutdown") > slices.Index(recorded, name+" close") {
			t.Errorf("%s was closed before it was shut down: %v", name, recorded)
		}
	}
}

// A SIGHUP that lands during shutdown must not build a router that nothing
// will drain, so a stopped reloader refuses and keeps serving the router it
// had.
func TestReloadRefusedAfterShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	routes, steps := fakeReloader(t, path, func(int) error { return nil })

	if err := routes.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := routes.Reload(); err == nil {
		t.Error("Reload after Shutdown succeeded")
	}
	if got := servedBy(t, routes); got != "router-1" {
		t.Errorf("served by %q after a refused reload, want router-1", got)
	}
	if err := routes.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if diff := cmp.Diff([]string{"router-1 shutdown", "router-1 close"}, steps.recorded()); diff != "" {
		t.Errorf("teardown steps differ:\n%s", diff)
	}
}

func TestReloadRefusals(t *testing.T) {
	buildErr := errors.New("favicon unreadable")
	for _, tc := range []struct {
		name string
		// edit changes the deployment between the first load and the reload.
		edit func(t *testing.T, path string)
		// buildErr is what the second build reports.
		buildErr error
		reason   string
	}{
		{
			name:   "file removed",
			edit:   func(_ *testing.T, path string) { os.Remove(path) },
			reason: "no such file",
		},
		{
			name: "file does not parse",
			edit: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(`{"node": `), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			reason: "parse",
		},
		{
			name: "file does not validate",
			edit: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(`{"node": {"hostname": "tailgate", "port": 443}, "policy": [{"upstream": "ghost"}]}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			reason: "ghost",
		},
		{
			name: "allow condition names no person",
			edit: func(t *testing.T, path string) {
				t.Helper()
				raw := fmt.Sprintf(`{
  "node": {"hostname": "tailgate", "port": 443},
  "upstreams": [{"name": %q, "transport": "http", "url": "http://127.0.0.1:9000/mcp"}],
  "policy": [{"upstream": %q, "allow": [{"claim": {"client_id": "https://client.example.com/oauth/client"}}]}],
}`, testUpstream, testUpstream)
				if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			reason: "must name a sub or an email",
		},
		{
			name: "node section changed",
			edit: func(t *testing.T, path string) {
				t.Helper()
				writeConfig(t, path, "gate", "http://127.0.0.1:9000/mcp", "1")
			},
			reason: "node.hostname changed",
		},
		{
			name: "admin section changed",
			edit: func(t *testing.T, path string) {
				t.Helper()
				raw := fmt.Sprintf(`{
  "node": {"hostname": "tailgate", "port": 443},
  "admin": {"port": 8080, "people": ["you@example.com"]},
  "upstreams": [{"name": %q, "transport": "http", "url": "http://127.0.0.1:9000/mcp"}],
}`, testUpstream)
				if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			reason: "admin changed",
		},
		{
			name:     "router does not build",
			edit:     func(*testing.T, string) {},
			buildErr: buildErr,
			reason:   buildErr.Error(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tailgate.hujson")
			routes, steps := fakeReloader(t, path, func(n int) error {
				if n > 1 {
					return tc.buildErr
				}
				return nil
			})
			tc.edit(t, path)

			err := routes.Reload()
			if err == nil {
				t.Fatal("Reload accepted the change")
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("error %q does not name %q", err, tc.reason)
			}
			if got := servedBy(t, routes); got != "router-1" {
				t.Errorf("served by %q after a refused reload, want router-1", got)
			}
			if steps := steps.recorded(); len(steps) != 0 {
				t.Errorf("a refused reload tore something down: %v", steps)
			}
			if last := routes.LastReload(); last == nil || !errors.Is(last.Err, err) {
				t.Errorf("LastReload = %+v, want the refusal", last)
			}
		})
	}
}

func TestNodeChanges(t *testing.T) {
	running := config.Node{Hostname: "tailgate", StateDir: "/var/lib/tailgate", Port: 443, Tailnet: "example.ts.net", Tags: []string{"tag:tailgate"}}
	for _, tc := range []struct {
		name string
		edit func(n *config.Node)
		want []string
	}{
		{name: "unchanged", edit: func(*config.Node) {}},
		{name: "hostname", edit: func(n *config.Node) { n.Hostname = "gate" }, want: []string{"hostname"}},
		{name: "state dir", edit: func(n *config.Node) { n.StateDir = "/tmp/tailgate" }, want: []string{"state_dir"}},
		{name: "port", edit: func(n *config.Node) { n.Port = 8443 }, want: []string{"port"}},
		{name: "tailnet", edit: func(n *config.Node) { n.Tailnet = "" }, want: []string{"tailnet"}},
		{name: "tags", edit: func(n *config.Node) { n.Tags = nil }, want: []string{"tags"}},
		{name: "several", edit: func(n *config.Node) { n.Hostname, n.Port = "gate", 8443 }, want: []string{"hostname", "port"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loaded := running
			loaded.Tags = append([]string(nil), running.Tags...)
			tc.edit(&loaded)
			if diff := cmp.Diff(tc.want, nodeChanges(running, loaded)); diff != "" {
				t.Errorf("nodeChanges differs:\n%s", diff)
			}
		})
	}
}

// realReloader builds a reloader over the real handler and the real
// authorization server, so a reload runs the assembly a running tailgate runs
// rather than a stand-in for it.
func realReloader(t *testing.T, path string) (*reloader, *auth.Tokens, *resource.URLs) {
	t.Helper()

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	urls, err := resource.NewURLs(testFQDN, testPort)
	if err != nil {
		t.Fatalf("NewURLs: %v", err)
	}

	logger := discardLogger()
	tokens := auth.NewTokens()
	routes := newReloader(path, cfg, nil, logger)
	t.Cleanup(func() { routes.Close() })

	authServer, err := authserver.New(authserver.Options{
		Resources:   urls,
		HasUpstream: routes.HasUpstream,
		Authorize:   routes.Authorize,
		Tokens:      tokens,
		Identify: func(context.Context, netip.AddrPort) (auth.Identity, error) {
			return auth.Identity{}, errors.New("no tailnet in this test")
		},
		Member:  func(context.Context, string) (bool, error) { return false, errors.New("no tailnet in this test") },
		Clients: cimd.NewFetcher(http.DefaultClient),
		Logger:  logger,
	})
	if err != nil {
		t.Fatalf("authserver.New: %v", err)
	}
	if err := routes.start(cfg, func(cfg *config.Config) (served, error) {
		rt, err := handler(cfg, urls, tokens, authServer, logger, audit.New(logger))
		if err != nil {
			return nil, err
		}
		return rt, nil
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	return routes, tokens, urls
}

// metadataStatus asks the current router for the authorization-server metadata
// under the upstream, which only a router that built and swapped in answers.
func metadataStatus(routes *reloader) int {
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authserver.MetadataPath+"/mcp/"+testUpstream, nil))
	return rec.Code
}

// TestReloadRefusesAFileTheLoadAccepted covers the gap between the two gates a
// reload passes. The favicon names a file the config package never opens, so a
// document that loads cleanly can still fail the assembly, and that refusal
// has to leave the running configuration serving like any other.
func TestReloadRefusesAFileTheLoadAccepted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tailgate.hujson")
	writeConfig(t, path, "tailgate", "http://127.0.0.1:9000/mcp", "1")
	routes, _, _ := realReloader(t, path)

	raw := fmt.Sprintf(`{
  "node": {"hostname": "tailgate", "port": 443},
  "upstreams": [{"name": %q, "transport": "http", "url": "http://127.0.0.1:9000/mcp"}],
  "policy": [{"upstream": %q, "allow": [{"sub": "1"}]}],
  "favicon": %q,
}`, testUpstream, testUpstream, filepath.Join(dir, "missing.png"))
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if _, err := config.Load(path); err != nil {
		t.Fatalf("the load this test needs to accept refused it: %v", err)
	}
	err := routes.Reload()
	if err == nil {
		t.Fatal("Reload accepted a favicon that cannot be read")
	}
	if !strings.Contains(err.Error(), "missing.png") {
		t.Errorf("error %q does not name the file it could not read", err)
	}
	if got := metadataStatus(routes); got != http.StatusOK {
		t.Errorf("the running configuration answers %d after a refused reload, want 200", got)
	}
}

// TestReloadKeepsTokens drives the real handler through a reload. A token
// issued before the reload must still verify afterward, and the policy that
// decides what it reaches must be the reloaded one.
func TestReloadKeepsTokens(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(respondJSON))
	t.Cleanup(upstream.Close)

	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	writeConfig(t, path, "tailgate", upstream.URL, "1")
	routes, tokens, urls := realReloader(t, path)

	issued, err := tokens.Issue(auth.Grant{
		Identity: auth.Identity{Subject: "1", Email: "you@example.ts.net"},
		ClientID: "https://client.example.com/oauth/client",
		Resource: urls.ResourceURL(testUpstream),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	call := func() int {
		req := httptest.NewRequest(http.MethodPost, "/mcp/"+testUpstream, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+issued.AccessToken)
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		return rec.Code
	}

	if got := call(); got != http.StatusOK {
		t.Fatalf("before any reload: %d, want 200", got)
	}

	writeConfig(t, path, "tailgate", upstream.URL, "2")
	if err := routes.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := call(); got != http.StatusForbidden {
		t.Errorf("after the policy stopped allowing the subject: %d, want 403", got)
	}

	writeConfig(t, path, "tailgate", upstream.URL, "1")
	if err := routes.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := call(); got != http.StatusOK {
		t.Errorf("after the policy allowed the subject again: %d, want 200", got)
	}

	// The metadata for the upstream is served by whichever router is current,
	// and the authorization server's upstream check follows it.
	if got := metadataStatus(routes); got != http.StatusOK {
		t.Errorf("authorization-server metadata under the upstream: %d, want 200", got)
	}
}

// TestReloaderBeforeItStarts covers the window the reloader exists in before
// the router does. The authorization server is built holding this reloader and
// consults it per request, so every method has to answer for a process with
// nothing to serve rather than reach through a router that is not there.
func TestReloaderBeforeItStarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	writeConfig(t, path, "tailgate", "http://127.0.0.1:9000/mcp", "1")
	routes := newReloader(path, &config.Config{Node: config.Node{Hostname: "tailgate", Port: 443}}, nil, discardLogger())

	if routes.HasUpstream(testUpstream) {
		t.Error("HasUpstream named an upstream before a router was built")
	}
	if routes.Authorize(auth.Identity{Subject: "1"}, testUpstream).Allow {
		t.Error("Authorize allowed a caller before a router was built")
	}
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a request before anything serves got %d, want 503", rec.Code)
	}
	if err := routes.Reload(); err == nil {
		t.Error("Reload built a router before start did")
	}
	if err := routes.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	if err := routes.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// A build that fails at startup leaves the reloader with nothing, and serve
// tears it down on the way out regardless.
func TestReloaderStartFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	writeConfig(t, path, "tailgate", "http://127.0.0.1:9000/mcp", "1")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	routes := newReloader(path, cfg, nil, discardLogger())

	buildErr := errors.New("favicon unreadable")
	if err := routes.start(cfg, func(*config.Config) (served, error) { return nil, buildErr }); !errors.Is(err, buildErr) {
		t.Fatalf("start error = %v, want %v", err, buildErr)
	}
	if err := routes.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestReloadSetsTheLogLevel covers the closer look a running tailgate gets
// without a restart: the file's log_level applies on a reload that lands, and
// a refused reload leaves the level where it was.
func TestReloadSetsTheLogLevel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	routes, _ := fakeReloader(t, path, func(n int) error {
		if n > 2 {
			return errors.New("favicon unreadable")
		}
		return nil
	})
	level := new(slog.LevelVar)
	routes.level = level

	write := func(name string) {
		t.Helper()
		raw := fmt.Sprintf(`{"node": {"hostname": "tailgate", "port": 443}, "log_level": %q}`, name)
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("trace")
	if err := routes.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := level.Level(); got != config.LevelTrace {
		t.Errorf("level after reload = %v, want trace", got)
	}

	write("warn")
	if err := routes.Reload(); err == nil {
		t.Fatal("Reload accepted a router that failed to build")
	}
	if got := level.Level(); got != config.LevelTrace {
		t.Errorf("level after a refused reload = %v, want trace unchanged", got)
	}
}

func TestConsentChanged(t *testing.T) {
	you := config.Person{ID: "you", Email: "you@example.com"}
	passkey := config.Consent{Identity: config.IdentityPasskey, People: []config.Person{you}}
	for _, tc := range []struct {
		name    string
		running config.Consent
		loaded  config.Consent
		want    bool
	}{
		{name: "unchanged default", running: config.Consent{}, loaded: config.Consent{}},
		{name: "default spelled out", running: config.Consent{}, loaded: config.Consent{Identity: config.IdentityTailnet}},
		{name: "profile switched", running: config.Consent{}, loaded: passkey, want: true},
		{name: "person added", running: passkey, loaded: config.Consent{Identity: config.IdentityPasskey, People: []config.Person{you, {ID: "other", Email: "other@example.com"}}}, want: true},
		{name: "person renamed", running: passkey, loaded: config.Consent{Identity: config.IdentityPasskey, People: []config.Person{{ID: "you", Email: "you@example.com", Name: "You"}}}, want: true},
		{name: "grant lifetime changed", running: passkey, loaded: config.Consent{Identity: config.IdentityPasskey, People: passkey.People, GrantLifetime: "2160h"}, want: true},
		{name: "idle lifetime changed", running: config.Consent{}, loaded: config.Consent{GrantIdleLifetime: "24h"}, want: true},
		{name: "default idle lifetime spelled out", running: config.Consent{}, loaded: config.Consent{GrantIdleLifetime: "720h"}},
		{name: "default grant lifetime spelled out", running: passkey, loaded: config.Consent{Identity: config.IdentityPasskey, People: passkey.People, GrantLifetime: "720h"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := consentChanged(tc.running, tc.loaded); got != tc.want {
				t.Errorf("consentChanged = %v, want %v", got, tc.want)
			}
		})
	}
}
