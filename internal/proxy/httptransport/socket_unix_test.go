//go:build unix

package httptransport

import (
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// TestSocketUpstream proxies to an upstream listening only on a Unix-domain
// socket. The target URL's host resolves nowhere. The upstream still sees the
// target's path and host.
func TestSocketUpstream(t *testing.T) {
	dir, err := os.MkdirTemp("", "tg") //nolint:usetesting // The test name in t.TempDir's path pushes a socket past macOS's 104-byte sun_path.
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "mcp.sock")

	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	type seen struct{ path, host string }
	requests := make(chan seen, 1)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- seen{path: r.URL.Path, host: r.Host}
		w.WriteHeader(http.StatusAccepted)
	}))
	origin.Listener = listener
	origin.Start()
	defer origin.Close()

	target, err := url.Parse("http://sqlite.invalid/mcp")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	transport := New(target, slog.New(slog.DiscardHandler), Socket(socket))
	defer transport.Close()
	gateway := httptest.NewServer(transport)
	defer gateway.Close()

	resp := postMessage(t, gateway.Client(), gateway.URL, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}
	got := <-requests
	if got.path != "/mcp" || got.host != "sqlite.invalid" {
		t.Fatalf("upstream saw path %q host %q, want /mcp and sqlite.invalid", got.path, got.host)
	}
}

// TestSocketUpstreamUnreachable answers 502 when nothing listens on the socket,
// the same as an unreachable TCP upstream.
func TestSocketUpstreamUnreachable(t *testing.T) {
	dir, err := os.MkdirTemp("", "tg") //nolint:usetesting // The test name in t.TempDir's path pushes a socket past macOS's 104-byte sun_path.
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	target, err := url.Parse("http://sqlite.invalid/mcp")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	transport := New(target, slog.New(slog.DiscardHandler), Socket(filepath.Join(dir, "missing.sock")))
	defer transport.Close()
	gateway := httptest.NewServer(transport)
	defer gateway.Close()

	resp := postMessage(t, gateway.Client(), gateway.URL, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}
}
