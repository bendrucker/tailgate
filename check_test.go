package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestCheck(t *testing.T) {
	const valid = `{
  "node": {"hostname": "tailgate", "port": 443},
  "upstreams": [
    {"name": "files", "transport": "stdio", "command": "/bin/true"},
    {"name": "sqlite", "transport": "http", "url": "http://127.0.0.1:9000/mcp"},
  ],
  "policy": [{"upstream": "files", "allow": [{"email": "you@example.com"}]}],
}`

	for _, tc := range []struct {
		name string
		raw  string
		mode os.FileMode
		// stateMode is the mode of the directory STATE names, 0700 when zero.
		stateMode os.FileMode
		args      []string
		code      int
		stdout    string
		stderr    string
		jsonOut   *checkResult
	}{
		{
			name:   "valid config reports consent and upstreams",
			raw:    valid,
			stdout: "CONFIG is valid: consent tailnet+passkey, upstreams [files sqlite]\n",
		},
		{
			name:    "valid config as json",
			raw:     valid,
			args:    []string{"--json"},
			jsonOut: &checkResult{Valid: true, Consent: "tailnet+passkey", Upstreams: []string{"files", "sqlite"}},
		},
		{
			name:   "unknown key is refused",
			raw:    `{"node": {"hostname": "tailgate", "port": 443}, "oidc": {}}`,
			code:   1,
			stderr: "tailgate check: config: unmarshal: json: unknown field \"oidc\"\n",
		},
		{
			name:    "group readable file is refused as json",
			raw:     valid,
			mode:    0o640,
			args:    []string{"--json"},
			code:    1,
			jsonOut: &checkResult{Error: "config: CONFIG is mode 0640, readable beyond its owner, and it holds every upstream's credentials"},
		},
		{
			name:   "favicon that cannot be read is refused",
			raw:    `{"node": {"hostname": "tailgate", "port": 443}, "favicon": "/nonexistent/favicon.ico"}`,
			code:   1,
			stderr: "tailgate check: site: read favicon: open /nonexistent/favicon.ico: no such file or directory\n",
		},
		{
			name: "tls ingress with acme reports the passkey profile",
			raw: `{
  "node": {"state_dir": "STATE"},
  "ingress": {"mode": "tls", "public_url": "https://mcp.example.com", "listen": ":8443"},
  "consent": {"identity": "passkey", "people": [{"id": "1", "email": "you@example.com"}]},
  "upstreams": [{"name": "sqlite", "transport": "http", "url": "http://127.0.0.1:9000/mcp"}],
}`,
			stdout: "CONFIG is valid: consent passkey, upstreams [sqlite]\n",
		},
		{
			name: "tls ingress with a missing certificate file is refused",
			raw: `{
  "node": {"state_dir": "STATE"},
  "ingress": {"mode": "tls", "public_url": "https://mcp.example.com", "listen": ":8443", "cert_file": "/nonexistent/cert.pem", "key_file": "/nonexistent/key.pem"},
  "consent": {"identity": "passkey", "people": [{"id": "1", "email": "you@example.com"}]},
}`,
			code:   1,
			stderr: "tailgate check: tlsingress: stat /nonexistent/cert.pem: no such file or directory\n",
		},
		{
			name: "tls ingress with a state dir readable beyond its owner is refused",
			raw: `{
  "node": {"state_dir": "STATE"},
  "ingress": {"mode": "tls", "public_url": "https://mcp.example.com", "listen": ":8443"},
  "consent": {"identity": "passkey", "people": [{"id": "1", "email": "you@example.com"}]},
}`,
			stateMode: 0o755,
			code:      1,
			stderr:    "tailgate check: state dir STATE is mode 0755, readable beyond its owner, and it holds the token file, the admin socket, and the ACME account key\n",
		},
		{
			name:   "unexpected argument is a usage error",
			raw:    valid,
			args:   []string{"extra"},
			code:   2,
			stderr: "tailgate check: unexpected argument extra\nRun 'tailgate check --help' for usage.\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tailgate.hujson")
			mode := tc.mode
			if mode == 0 {
				mode = 0o600
			}
			state := t.TempDir()
			stateMode := tc.stateMode
			if stateMode == 0 {
				stateMode = 0o700
			}
			if err := os.Chmod(state, stateMode); err != nil {
				t.Fatal(err)
			}
			raw := strings.ReplaceAll(tc.raw, "STATE", state)
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer
			code := run(append([]string{"check", "--config", path}, tc.args...), &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit code = %d, want %d\nstderr:\n%s", code, tc.code, stderr.String())
			}

			if tc.jsonOut != nil {
				var got checkResult
				if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
					t.Fatalf("decode %q: %v", stdout.String(), err)
				}
				want := *tc.jsonOut
				want.Path = path
				want.Error = strings.ReplaceAll(want.Error, "CONFIG", path)
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("result differs:\n%s", diff)
				}
				return
			}
			if diff := cmp.Diff(strings.ReplaceAll(tc.stdout, "CONFIG", path), stdout.String()); diff != "" {
				t.Errorf("stdout differs:\n%s", diff)
			}
			if diff := cmp.Diff(strings.NewReplacer("CONFIG", path, "STATE", state).Replace(tc.stderr), stderr.String()); diff != "" {
				t.Errorf("stderr differs:\n%s", diff)
			}
		})
	}
}
