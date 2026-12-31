package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/admin"
)

type fakeReload struct {
	err   error
	calls int
}

func (f *fakeReload) Reload() error {
	f.calls++
	return f.err
}

func TestReloadCommand(t *testing.T) {
	for _, tc := range []struct {
		name      string
		refusal   error
		code      int
		stdout    string
		stderr    string
		wantCalls int
	}{
		{
			name:      "applied reload reports success",
			stdout:    "configuration reloaded\n",
			wantCalls: 1,
		},
		{
			name:      "refusal reason reaches the caller",
			refusal:   errors.New("reload: node.port changed, which takes a restart to apply"),
			code:      1,
			stderr:    "tailgate reload: node.port changed, which takes a restart to apply\n",
			wantCalls: 1,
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
			reloader := &fakeReload{err: tc.refusal}
			server := admin.Server(nil, reloader, nil, slog.New(slog.DiscardHandler))
			go func() { _ = server.Serve(ln) }()
			t.Cleanup(func() { server.Close() })

			path := filepath.Join(t.TempDir(), "tailgate.hujson")
			raw := fmt.Sprintf(`{"node": {"hostname": "tailgate", "port": 443, "state_dir": %q}}`, stateDir)
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer
			code := run([]string{"reload", "--config", path}, &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit code = %d, want %d\nstderr:\n%s", code, tc.code, stderr.String())
			}
			if diff := cmp.Diff(tc.stdout, stdout.String()); diff != "" {
				t.Errorf("stdout differs:\n%s", diff)
			}
			if diff := cmp.Diff(tc.stderr, stderr.String()); diff != "" {
				t.Errorf("stderr differs:\n%s", diff)
			}
			if reloader.calls != tc.wantCalls {
				t.Errorf("reloads = %d, want %d", reloader.calls, tc.wantCalls)
			}
		})
	}
}

func TestReloadCommandWithoutStateDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailgate.hujson")
	if err := os.WriteFile(path, []byte(`{"node": {"hostname": "tailgate", "port": 443}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"reload", "--config", path}, &stdout, &stderr); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	want := "tailgate reload: the config sets no node.state_dir, so tailgate has no admin socket: send it SIGHUP instead\n"
	if diff := cmp.Diff(want, stderr.String()); diff != "" {
		t.Errorf("stderr differs:\n%s", diff)
	}
}
