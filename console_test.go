package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/adminui"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
)

// tailnetNode is a fakeNode that can also listen on the tailnet alone.
type tailnetNode struct {
	*fakeNode

	console chan net.Listener
}

func (n *tailnetNode) ListenTailnet(int) (net.Listener, error) {
	n.steps.record("listen tailnet")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		n.console <- ln
	}
	return ln, err
}

func (n *tailnetNode) Users(context.Context) ([]auth.Identity, error) { return nil, nil }

func (n *tailnetNode) Identify(context.Context, netip.AddrPort) (auth.Identity, error) {
	return auth.Identity{Subject: "1", Email: "you@example.com"}, nil
}

func TestServeConsole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	writeConfig(t, path, "tailgate", "http://127.0.0.1:9000/mcp", "1")
	for _, tc := range []struct {
		name    string
		node    endpoint
		status  int
		wantErr error
		steps   []string
	}{
		{
			name:   "an ingress with a tailnet listener serves the console",
			node:   &tailnetNode{fakeNode: &fakeNode{fqdn: testFQDN, listening: make(chan struct{})}, console: make(chan net.Listener, 1)},
			status: http.StatusOK,
			steps:  []string{"up", "listen tailnet", "listen", "stop", "close node"},
		},
		{
			name:    "an ingress without one refuses to start",
			node:    &fakeNode{fqdn: testFQDN, listening: make(chan struct{})},
			wantErr: adminui.ErrNoListener,
			steps:   []string{"up", "close node"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Admin = &config.Admin{Port: 8080, People: []string{"you@example.com"}}
			steps := &recorder{}
			var base *fakeNode
			var identify func(context.Context, netip.AddrPort) (auth.Identity, error)
			switch n := tc.node.(type) {
			case *tailnetNode:
				base, identify = n.fakeNode, n.Identify
			case *fakeNode:
				base, identify = n, n.Identify
			}
			base.steps = steps

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			served := make(chan error, 1)
			node, _ := tc.node.(tailnet)
			in := funnel{endpoint: tc.node, tailnet: node, node: cfg.Node, public: cfg.Ingress, timeout: joinTimeout}
			go func() { served <- serve(ctx, discardLogger(), in, identify, cfg, options{ConfigPath: path}) }()

			if tc.wantErr != nil {
				if err := <-served; !errors.Is(err, tc.wantErr) {
					t.Fatalf("serve = %v, want %v", err, tc.wantErr)
				}
			} else {
				ln := <-tc.node.(*tailnetNode).console
				<-base.listening
				resp, err := http.Get("http://" + ln.Addr().String() + "/")
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != tc.status || !strings.Contains(string(body), "<strong>"+testUpstream+"</strong>") {
					t.Errorf("console answered %d:\n%s", resp.StatusCode, body)
				}
				cancel()
				if err := <-served; err != nil {
					t.Fatalf("serve: %v", err)
				}
			}
			if diff := cmp.Diff(tc.steps, steps.recorded()); diff != "" {
				t.Errorf("node steps differ:\n%s", diff)
			}
		})
	}
}

func TestConsoleUsers(t *testing.T) {
	consent := config.Consent{Identity: config.IdentityPasskey, People: []config.Person{
		{ID: "you", Email: "you@example.com", Name: "You"},
		{ID: "new", Email: "new@example.com"},
	}}
	holders := []auth.Holder{
		{Subject: "42", Email: "old@example.com", Grants: 1},
		{Subject: "77", Passkeys: 1},
		{Subject: "you", Email: "you@example.com", Name: "Stale", Passkeys: 1, Grants: 2},
	}
	tailnet := []auth.Identity{
		{Subject: "42", Email: "old@example.com", Claims: map[string]any{"name": "Old"}},
		{Subject: "77", Email: "keys@example.com", Claims: map[string]any{"name": "Keys"}},
		{Subject: "88", Email: "fresh@example.com", Claims: map[string]any{"name": "Fresh"}},
	}
	want := []adminui.User{
		{Subject: "you", Login: "you@example.com", Name: "You", Passkeys: 1, Grants: 2},
		{Subject: "new", Login: "new@example.com"},
		{Subject: "42", Login: "old@example.com", Grants: 1},
		{Subject: "77", Login: "keys@example.com", Name: "Keys", Passkeys: 1},
		{Subject: "88", Login: "fresh@example.com", Name: "Fresh"},
	}
	if diff := cmp.Diff(want, consoleUsers(consent, holders, tailnet)); diff != "" {
		t.Errorf("consoleUsers (-want +got):\n%s", diff)
	}
}
