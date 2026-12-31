package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/adminui"
	"github.com/bendrucker/tailgate/internal/config"
)

// newStatusReport is a report with a reachable upstream and no reload. Each case changes what it needs.
func newStatusReport() statusReport {
	return statusReport{
		Version:    "v1.2.3",
		FQDN:       "tailgate.example.ts.net",
		Port:       443,
		Consent:    "tailnet+passkey",
		Started:    time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC),
		Persistent: true,
		Upstreams: []adminui.Upstream{{
			Name: "sqlite", Transport: "http", Target: "http://127.0.0.1:9000/mcp",
			Check: adminui.Check{OK: true, Detail: "connected in 1ms"},
		}},
		Users: []adminui.User{{Subject: "1", Login: "you@example.com", Passkeys: 1, Grants: 2}},
	}
}

func TestStatusCommand(t *testing.T) {
	refused := newStatusReport()
	refused.Reload = &adminui.Reload{At: time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC), Err: "reload: node.port changed, which takes a restart to apply"}
	down := newStatusReport()
	down.Upstreams[0].Check = adminui.Check{Detail: "connection refused"}

	for _, tc := range []struct {
		name   string
		report statusReport
		err    error
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{
			name:   "healthy report prints a summary",
			report: newStatusReport(),
			stdout: `tailgate v1.2.3 at tailgate.example.ts.net:443, consent tailnet+passkey, up since 2026-12-31T08:00:00Z
tokens and passkeys persist in state_dir
reload: none since start
upstreams:
  ok   sqlite (http http://127.0.0.1:9000/mcp): connected in 1ms
users:
  you@example.com: 1 passkeys, 2 grants
`,
		},
		{
			name:   "unreachable upstream exits nonzero",
			report: down,
			args:   []string{"--json"},
			code:   1,
			stdout: `{"version":"v1.2.3","fqdn":"tailgate.example.ts.net","port":443,"consent":"tailnet+passkey","started":"2026-12-31T08:00:00Z","persistent":true,"reload":null,"upstreams":[{"name":"sqlite","transport":"http","target":"http://127.0.0.1:9000/mcp","check":{"ok":false,"detail":"connection refused"}}],"users":[{"subject":"1","login":"you@example.com","passkeys":1,"grants":2}]}
`,
		},
		{
			name:   "refused reload exits nonzero",
			report: refused,
			code:   1,
			stdout: `tailgate v1.2.3 at tailgate.example.ts.net:443, consent tailnet+passkey, up since 2026-12-31T08:00:00Z
tokens and passkeys persist in state_dir
reload: refused at 2026-12-31T09:00:00Z: reload: node.port changed, which takes a restart to apply
upstreams:
  ok   sqlite (http http://127.0.0.1:9000/mcp): connected in 1ms
users:
  you@example.com: 1 passkeys, 2 grants
`,
		},
		{
			name:   "starting process reports why",
			err:    errors.New("tailgate is still starting"),
			code:   1,
			stderr: "tailgate status: tailgate is still starting\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir, err := os.MkdirTemp("", "tg") //nolint:usetesting // t.TempDir on macOS is longer than a socket address holds.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(stateDir) })
			ln, err := admin.Listen(t.Context(), admin.SocketPath(stateDir))
			if err != nil {
				t.Fatal(err)
			}
			status := func(context.Context) (any, error) {
				if tc.err != nil {
					return nil, tc.err
				}
				return tc.report, nil
			}
			server := admin.Server(nil, nil, status, slog.New(slog.DiscardHandler))
			go func() { _ = server.Serve(ln) }()
			t.Cleanup(func() { server.Close() })

			path := filepath.Join(t.TempDir(), "tailgate.hujson")
			raw := fmt.Sprintf(`{"node": {"hostname": "tailgate", "port": 443, "state_dir": %q}}`, stateDir)
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer
			code := run(append([]string{"status", "--config", path}, tc.args...), &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit code = %d, want %d\nstderr:\n%s", code, tc.code, stderr.String())
			}
			if diff := cmp.Diff(tc.stdout, stdout.String()); diff != "" {
				t.Errorf("stdout differs:\n%s", diff)
			}
			if diff := cmp.Diff(tc.stderr, stderr.String()); diff != "" {
				t.Errorf("stderr differs:\n%s", diff)
			}
		})
	}
}

func TestStatusReportWaitsForTheFirstRouter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	routes := newReloader(path, &config.Config{}, nil, slog.New(slog.DiscardHandler))
	_, err := consoleStatus{routes: routes}.report(t.Context())
	if err == nil || err.Error() != "tailgate is still starting" {
		t.Errorf("report before start = %v, want the still-starting refusal", err)
	}
}
