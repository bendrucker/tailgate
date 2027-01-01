package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/proxy/httptransport"
	"github.com/bendrucker/tailgate/internal/proxy/stdiotransport"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return parsed
}

func TestUpstreamRoute(t *testing.T) {
	for _, tc := range []struct {
		name           string
		upstream       config.Upstream
		expectedType   any
		managesSession bool
	}{
		{
			name: "http",
			upstream: config.Upstream{
				Name:      "docs",
				Transport: config.TransportHTTP,
				URL:       mustParseURL(t, "http://127.0.0.1:9000/mcp"),
			},
			expectedType: (*httptransport.Transport)(nil),
		},
		{
			name: "stdio",
			upstream: config.Upstream{
				Name:             "files",
				Transport:        config.TransportStdio,
				Command:          "mcp-files",
				Args:             []string{"--root", "/srv"},
				MaxChildren:      2,
				MaxTotalChildren: 16,
				IdleTimeout:      90 * time.Second,
			},
			expectedType: (*stdiotransport.Transport)(nil),
			// The router must not bind sessions this transport binds itself.
			managesSession: true,
		},
		{
			name: "stdio under its own credential",
			upstream: config.Upstream{
				Name:       "files",
				Transport:  config.TransportStdio,
				Command:    "mcp-files",
				Credential: &config.Credential{UID: 570, GID: 570},
			},
			expectedType:   (*stdiotransport.Transport)(nil),
			managesSession: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := discardLogger()
			route, err := upstreamRoute(tc.upstream, logger, audit.New(logger))
			if err != nil {
				t.Fatalf("upstreamRoute: %v", err)
			}
			defer route.Transport.Close()

			if route.Name != tc.upstream.Name {
				t.Errorf("expected name %s, got %s", tc.upstream.Name, route.Name)
			}
			if got, expected := fmt.Sprintf("%T", route.Transport), fmt.Sprintf("%T", tc.expectedType); got != expected {
				t.Errorf("expected transport %s, got %s", expected, got)
			}
			if route.TransportManagesSessions != tc.managesSession {
				t.Errorf("expected TransportManagesSessions %t, got %t", tc.managesSession, route.TransportManagesSessions)
			}
		})
	}
}

// The config checks an upstream's total child cap against the per-identity
// default without importing the transport that owns it, so the two must agree
// or a file is refused, or accepted, against the wrong number.
func TestConfigRestatesTheStdioChildDefault(t *testing.T) {
	if config.DefaultMaxChildren != stdiotransport.DefaultMaxSessions {
		t.Errorf("config.DefaultMaxChildren = %d, stdiotransport.DefaultMaxSessions = %d", config.DefaultMaxChildren, stdiotransport.DefaultMaxSessions)
	}
}

// A transport name the switch does not know is all a parsed configuration
// leaves for this to reject, since every value an upstream carries was parsed
// before it got here.
func TestUpstreamRouteRejectsUnknownTransport(t *testing.T) {
	logger := discardLogger()
	route, err := upstreamRoute(config.Upstream{Name: "docs", Transport: "grpc"}, logger, audit.New(logger))
	if err == nil {
		route.Transport.Close()
		t.Fatal("expected an error for an unknown transport")
	}
}

// TestUpstreamsClosesOnFailure covers the leak a partial build would leave. A
// stdio transport runs a reaper goroutine from construction, so an upstream
// built before the failing one is closed rather than dropped.
func TestUpstreamsClosesOnFailure(t *testing.T) {
	logger := discardLogger()
	routes, err := upstreams([]config.Upstream{
		{Name: "files", Transport: config.TransportStdio, Command: "mcp-files"},
		{Name: "docs", Transport: "grpc"},
	}, logger, audit.New(logger))
	if err == nil {
		t.Cleanup(func() {
			if err := closeUpstreams(routes); err != nil {
				t.Errorf("close: %v", err)
			}
		})
		t.Fatal("expected error")
	}
	if routes != nil {
		t.Errorf("expected no routes, got %d", len(routes))
	}
}

// TestUpstreamsLearnTheirCaller runs each transport as configured and has the
// server echo what it was told, for two people on one upstream.
func TestUpstreamsLearnTheirCaller(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":[%q,%q,%q]}`, r.Header.Get("X-Tailgate-User-Id"), r.Header.Get("X-Tailgate-Subject"), r.Header.Get("X-Tailgate-Email"))
	}))
	defer echo.Close()
	const script = `read -r line
id=${line#*\"id\":\"}
printf '{"jsonrpc":"2.0","id":"%s","result":{"id":["%s","%s","%s"]}}\n' "${id%%\"*}" "$TAILGATE_USER_ID" "$TAILGATE_SUBJECT" "$TAILGATE_EMAIL"
cat >/dev/null`

	people := []auth.Identity{
		{Subject: "12345", Email: "you@example.com"},
		{Subject: "67890", Email: "them@example.com"},
	}
	for _, transport := range []config.Upstream{
		{Name: "http", Transport: config.TransportHTTP, URL: mustParseURL(t, echo.URL)},
		{Name: "stdio", Transport: config.TransportStdio, Command: "/bin/sh", Args: []string{"-c", script}},
	} {
		for _, tc := range []struct {
			name             string
			userID, identity bool
		}{
			{name: "neither"},
			{name: "user ID", userID: true},
			{name: "identity", identity: true},
			{name: "both", userID: true, identity: true},
		} {
			t.Run(transport.Name+" "+tc.name, func(t *testing.T) {
				upstream := transport
				upstream.ForwardUserID, upstream.ForwardIdentity = tc.userID, tc.identity
				logger := discardLogger()
				route, err := upstreamRoute(upstream, logger, audit.New(logger))
				if err != nil {
					t.Fatalf("upstreamRoute: %v", err)
				}
				defer route.Transport.Close()

				for _, person := range people {
					var id, subject, email string
					if tc.userID {
						id = person.UserID()
					}
					if tc.identity {
						subject, email = person.Subject, person.Email
					}
					want := fmt.Sprintf(`"id":[%q,%q,%q]`, id, subject, email)
					if got := initializeAs(t.Context(), route.Transport, person); !strings.Contains(got, want) {
						t.Errorf("%s was told %s, want %s", person.Email, got, want)
					}
				}
			})
		}
	}
}

func initializeAs(ctx context.Context, handler http.Handler, person auth.Identity) string {
	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	r := httptest.NewRequestWithContext(auth.WithIdentity(ctx, person), http.MethodPost, "/", body)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	got, _ := io.ReadAll(w.Result().Body)
	return string(got)
}
