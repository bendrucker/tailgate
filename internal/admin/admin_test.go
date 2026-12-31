package admin

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeEnroller struct {
	got EnrollRequest
	err error
}

func (f *fakeEnroller) CreateEnrollment(email string, replace bool) (string, error) {
	f.got = EnrollRequest{Email: email, Replace: replace}
	return "https://tailgate.example.ts.net/enroll#code", f.err
}

func TestEnrollOverTheSocket(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		want    string
		wantErr string
	}{
		{name: "code created", want: "https://tailgate.example.ts.net/enroll#code"},
		{name: "code refused", err: errors.New("too many enrollment codes"), wantErr: "too many enrollment codes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "tg") //nolint:usetesting // t.TempDir on macOS is longer than a socket address holds. //nolint:usetesting // t.TempDir on macOS is longer than a socket address holds.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			path := SocketPath(dir)
			ln, err := Listen(t.Context(), path)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat socket: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("socket mode = %#o, want 0600", perm)
			}
			enroller := &fakeEnroller{err: tc.err}
			server := Server(enroller, nil, nil, slog.New(slog.DiscardHandler))
			go func() { _ = server.Serve(ln) }()
			t.Cleanup(func() { server.Close() })

			got, err := Enroll(t.Context(), path, EnrollRequest{Email: "you@example.com", Replace: true})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Enroll error = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("Enroll = %q, %v, want %q", got, err, tc.want)
			}
			if want := (EnrollRequest{Email: "you@example.com", Replace: true}); enroller.got != want {
				t.Errorf("enroller got %+v, want %+v", enroller.got, want)
			}
		})
	}
}

func TestListenReplacesAStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "tg") //nolint:usetesting // t.TempDir on macOS is longer than a socket address holds.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := SocketPath(dir)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(t.Context(), path)
	if err != nil {
		t.Fatalf("Listen over a stale socket: %v", err)
	}
	ln.Close()
}

func TestListenRefusesAPathTooLongToBind(t *testing.T) {
	path := filepath.Join("/", strings.Repeat("d", maxSocketPath), socketName)
	if _, err := Listen(t.Context(), path); err == nil || !strings.Contains(err.Error(), "shorter node.state_dir") {
		t.Errorf("Listen(%d-byte path) = %v, want a refusal naming the fix", len(path), err)
	}
}
