package config

import (
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// ownerOnlyCopy stages the golden config at a mode Load accepts. The original
// lives in testdata, where a checkout gives it the world-readable mode Load
// refuses.
func ownerOnlyCopy(t *testing.T) string {
	t.Helper()
	const source = "testdata/tailgate.hujson"
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatalf("read %s: %v", source, err)
	}
	path := filepath.Join(t.TempDir(), filepath.Base(source))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return parsed
}

func TestLoad(t *testing.T) {
	got, err := Load(ownerOnlyCopy(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := &Config{
		Node: Node{Hostname: "tailgate", StateDir: "/var/lib/tailgate", Port: 443},
		Upstreams: []Upstream{
			{Name: "github", Transport: "http", URL: mustParseURL(t, "http://127.0.0.1:9000/mcp")},
		},
		Policy: []Rule{
			{Upstream: "github", Allow: []Match{{Email: "ben@tail-scale.ts.net"}}},
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Load mismatch (-want +got):\n%s", diff)
	}
}

// TestLoadReaderParsesStdio covers the values a stdio upstream reaches its
// transport with, which are the ones no consumer parses a second time.
func TestLoadReaderParsesStdio(t *testing.T) {
	got, err := LoadReader(strings.NewReader(`{
		"node": {"hostname": "tailgate", "port": 443},
		"upstreams": [{
			"name": "files",
			"transport": "stdio",
			"command": "mcp-files",
			"args": ["--root", "/srv"],
			"max_children": 2,
			"max_total_children": 16,
			"idle_timeout": "90s",
			"uid": 570,
			"gid": 570,
		}],
	}`))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	want := []Upstream{{
		Name:             "files",
		Transport:        TransportStdio,
		Command:          "mcp-files",
		Args:             []string{"--root", "/srv"},
		MaxChildren:      2,
		MaxTotalChildren: 16,
		IdleTimeout:      90 * time.Second,
		Credential:       &Credential{UID: 570, GID: 570},
	}}
	if diff := cmp.Diff(want, got.Upstreams); diff != "" {
		t.Errorf("upstreams mismatch (-want +got):\n%s", diff)
	}
}

// TestLoadReaderAcceptsHuJSON covers the comments and trailing commas the
// format allows, which are what an operator's file actually looks like.
func TestLoadReaderAcceptsHuJSON(t *testing.T) {
	cfg, err := LoadReader(strings.NewReader(`{
		// the node this tailgate joins as
		"node": {"hostname": "tailgate", "port": 8443},
	}`))
	if err != nil {
		t.Fatalf("LoadReader: %v", err)
	}
	if cfg.Node.Port != 8443 {
		t.Errorf("expected port 8443, got %d", cfg.Node.Port)
	}
}

func TestLoadReaderRejects(t *testing.T) {
	for _, tc := range []struct {
		name     string
		document string
		reason   string
	}{
		{
			name:     "unclosed document",
			document: `{"node": `,
			reason:   "parse hujson",
		},
		{
			// A removed or typoed policy key must fail loudly: silently
			// dropping it would leave an empty match allowing every identity.
			name: "unknown policy key",
			document: `{
				"node": {"hostname": "tailgate", "port": 443},
				"upstreams": [{"name": "github", "transport": "http", "url": "http://127.0.0.1:9000/mcp"}],
				"policy": [{"upstream": "github", "allow": [{"group": "eng"}]}],
			}`,
			reason: "unmarshal",
		},
		{
			name:     "unknown top level key",
			document: `{"node": {"hostname": "tailgate", "port": 443}, "oidc": {}}`,
			reason:   "unmarshal",
		},
		{
			name:     "port as a string",
			document: `{"node": {"hostname": "tailgate", "port": "443"}}`,
			reason:   "unmarshal",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadReader(strings.NewReader(tc.document))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("error %q does not name %q", err, tc.reason)
			}
		})
	}
}

func TestParseRejectsNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		node Node
	}{
		{
			name: "no hostname",
			node: Node{Port: 443},
		},
		{
			name: "a port Funnel does not serve",
			node: Node{Hostname: "tailgate", Port: 8080},
		},
		{
			name: "a tailnet that is not a bare suffix",
			node: Node{Hostname: "tailgate", Port: 443, Tailnet: "https://example.ts.net"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{Node: tc.node}
			if _, err := d.parse(); err == nil {
				t.Fatalf("expected an error for %+v", tc.node)
			}
		})
	}
}

func TestParseRejectsUnknownPolicyUpstream(t *testing.T) {
	d := document{
		Node:   Node{Hostname: "tailgate", Port: 443},
		Policy: []Rule{{Upstream: "ghost"}},
	}
	if _, err := d.parse(); err == nil {
		t.Fatal("expected error for policy referencing unknown upstream")
	}
}

func TestParseRejectsDuplicateUpstream(t *testing.T) {
	d := document{
		Node: Node{Hostname: "tailgate", Port: 443},
		Upstreams: []upstream{
			{Name: "github", Transport: TransportHTTP, URL: "http://127.0.0.1:9000/mcp"},
			{Name: "github", Transport: TransportHTTP, URL: "http://127.0.0.1:9001/mcp"},
		},
	}
	if _, err := d.parse(); err == nil {
		t.Fatal("expected error for a duplicate upstream name")
	}
}

func TestParseRejectsFailOpenPolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow []Match
	}{
		{
			name:  "no allow conditions",
			allow: nil,
		},
		{
			name:  "empty match",
			allow: []Match{{}},
		},
		{
			name:  "empty match alongside a real one",
			allow: []Match{{Email: "ben@example.com"}, {}},
		},
		{
			name:  "claim with empty value only",
			allow: []Match{{Claim: map[string]string{"name": ""}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: "github", Transport: "http", URL: "http://127.0.0.1:9000/mcp"}},
				Policy:    []Rule{{Upstream: "github", Allow: tc.allow}},
			}
			if _, err := d.parse(); err == nil {
				t.Fatal("expected error for allow-all policy shape")
			}
		})
	}
}

// TestParseRejectsUnevaluableClaimCondition covers a claim condition that sits
// beside a real one, so the rule reads as an allowance while the name or value
// it carries matches no identity: an empty one, or a claim tailgate never
// records on a grant.
func TestParseRejectsUnevaluableClaimCondition(t *testing.T) {
	for _, tc := range []struct {
		name  string
		match Match
	}{
		{
			name:  "empty claim name beside a subject",
			match: Match{Subject: "42", Claim: map[string]string{"": "value"}},
		},
		{
			name:  "empty claim value beside an email",
			match: Match{Email: "ben@example.com", Claim: map[string]string{"client_id": ""}},
		},
		{
			name:  "node claim, which tailgate does not record",
			match: Match{Email: "ben@example.com", Claim: map[string]string{"node": "laptop"}},
		},
		{
			name:  "scope claim, which tailgate does not issue",
			match: Match{Email: "ben@example.com", Claim: map[string]string{"scope": "openid"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: "github", Transport: "http", URL: "http://127.0.0.1:9000/mcp"}},
				Policy:    []Rule{{Upstream: "github", Allow: []Match{tc.match}}},
			}
			if _, err := d.parse(); err == nil {
				t.Fatal("expected error for a claim condition no identity can match")
			}
		})
	}
}

// A condition made only of claims fits every tailnet member: aud is the
// upstream's own URI, client_id anyone's who approves that client, and name
// whatever a person sets theirs to. The refusal says which condition it is.
func TestParseRejectsAllowConditionNamingNoPerson(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim map[string]string
	}{
		{name: "aud alone", claim: map[string]string{"aud": "https://tailgate.example.ts.net/mcp/github"}},
		{name: "client_id alone", claim: map[string]string{"client_id": "https://client.example.com/oauth/client"}},
		{name: "name alone", claim: map[string]string{"name": "Ben"}},
		{name: "every claim together", claim: map[string]string{"aud": "https://tailgate.example.ts.net/mcp/github", "client_id": "https://client.example.com/oauth/client", "name": "Ben"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node: Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{
					{Name: "files", Transport: "http", URL: "http://127.0.0.1:9001/mcp"},
					{Name: "github", Transport: "http", URL: "http://127.0.0.1:9000/mcp"},
				},
				Policy: []Rule{
					{Upstream: "files", Allow: []Match{{Subject: "42"}}},
					{Upstream: "github", Allow: []Match{{Email: "ben@example.com"}, {Claim: tc.claim}}},
				},
			}
			_, err := d.parse()
			if err == nil {
				t.Fatal("expected error for an allow condition that names no person")
			}
			for _, want := range []string{"policy[1].allow[1]", `"github"`, "must name a sub or an email"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func TestParseAcceptsMatchableClaims(t *testing.T) {
	for _, claim := range MatchClaims {
		t.Run(claim, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: "github", Transport: "http", URL: "http://127.0.0.1:9000/mcp"}},
				Policy:    []Rule{{Upstream: "github", Allow: []Match{{Email: "ben@example.com", Claim: map[string]string{claim: "value"}}}}},
			}
			if _, err := d.parse(); err != nil {
				t.Fatalf("parse: %v", err)
			}
		})
	}
}

func TestParseRejectsUpstreamName(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upstream string
	}{
		{name: "empty", upstream: ""},
		{name: "path traversal", upstream: ".."},
		{name: "embedded slash", upstream: "a/b"},
		{name: "query metachar", upstream: "a?b"},
		{name: "fragment metachar", upstream: "a#b"},
		{name: "uppercase", upstream: "Github"},
		{name: "leading hyphen", upstream: "-github"},
		{name: "trailing hyphen", upstream: "github-"},
		{name: "space", upstream: "git hub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: tc.upstream, Transport: "http", URL: "http://127.0.0.1:9000/mcp"}},
			}
			if _, err := d.parse(); err == nil {
				t.Fatalf("expected error for upstream name %q", tc.upstream)
			}
		})
	}
}

func TestParseNodeTags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tags    []string
		wantErr bool
	}{
		{name: "no tags"},
		{name: "one tag", tags: []string{"tag:tailgate"}},
		{name: "several tags", tags: []string{"tag:tailgate", "tag:mcp"}},
		{name: "a tag without its prefix", tags: []string{"tailgate"}, wantErr: true},
		{name: "a bare prefix names nothing", tags: []string{"tag:"}, wantErr: true},
		{name: "an empty entry", tags: []string{""}, wantErr: true},
		{name: "one bad tag among good ones", tags: []string{"tag:tailgate", "mcp"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{Node: Node{Hostname: "tailgate", Port: 443, Tags: tc.tags}}
			if _, err := d.parse(); (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// TestParseUpstreamURL covers the addresses an HTTP upstream can and cannot be
// reached at. An address no request could be built from has to fail the load,
// since a reload that accepted it would refuse to build the router it just
// promised.
func TestParseUpstreamURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "http", url: "http://127.0.0.1:9000/mcp"},
		{name: "https", url: "https://mcp.example.com/mcp"},
		{name: "missing", url: "", wantErr: true},
		{name: "relative", url: "/mcp", wantErr: true},
		{name: "no host", url: "http:///mcp", wantErr: true},
		{name: "a scheme no request goes out over", url: "ws://127.0.0.1:9000/mcp", wantErr: true},
		{name: "unparseable", url: "http://[::1", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: "docs", Transport: TransportHTTP, URL: tc.url}},
			}
			cfg, err := d.parse()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && cfg.Upstreams[0].URL.String() != tc.url {
				t.Errorf("expected url %s, got %s", tc.url, cfg.Upstreams[0].URL)
			}
		})
	}
}

func TestParseUpstreamTransport(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upstream upstream
		wantErr  bool
	}{
		{
			name:     "unknown transport",
			upstream: upstream{Name: "docs", Transport: "grpc"},
			wantErr:  true,
		},
		{
			name:     "no transport",
			upstream: upstream{Name: "docs"},
			wantErr:  true,
		},
		{
			name:     "stdio without a command",
			upstream: upstream{Name: "files", Transport: TransportStdio},
			wantErr:  true,
		},
		{
			name:     "stdio with a command",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{tc.upstream},
			}
			if _, err := d.parse(); (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		expected time.Duration
		wantErr  bool
	}{
		{name: "unset leaves the transport its own default", raw: ""},
		{name: "minutes", raw: "5m", expected: 5 * time.Minute},
		{name: "seconds", raw: "90s", expected: 90 * time.Second},
		{name: "not a duration", raw: "forever", wantErr: true},
		{name: "a bare number names no unit", raw: "90", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{Name: "files", Transport: TransportStdio, Command: "mcp-files", IdleTimeout: tc.raw}},
			}
			cfg, err := d.parse()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && cfg.Upstreams[0].IdleTimeout != tc.expected {
				t.Errorf("expected idle timeout %s, got %s", tc.expected, cfg.Upstreams[0].IdleTimeout)
			}
		})
	}
}

// TestParseChildCaps covers the upstream's total child cap against the
// per-identity one. A total below what one caller is allowed would be the real
// limit on every caller while max_children is the number the operator reads,
// so the file is refused rather than quietly reinterpreted.
func TestParseChildCaps(t *testing.T) {
	for _, tc := range []struct {
		name        string
		perIdentity int
		total       int
		wantErr     bool
	}{
		{name: "both unset leave the transport its own defaults"},
		{name: "a total above the per-identity cap", perIdentity: 2, total: 16},
		{name: "a total equal to the per-identity cap", perIdentity: 8, total: 8},
		{name: "a total below the per-identity cap", perIdentity: 8, total: 4, wantErr: true},
		{name: "a total at the default per-identity cap", total: DefaultMaxChildren},
		{name: "a total below the default per-identity cap", total: DefaultMaxChildren - 1, wantErr: true},
		{name: "a per-identity cap alone", perIdentity: 128},
		{name: "a negative total", total: -1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node: Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{{
					Name:             "files",
					Transport:        TransportStdio,
					Command:          "mcp-files",
					MaxChildren:      tc.perIdentity,
					MaxTotalChildren: tc.total,
				}},
			}
			cfg, err := d.parse()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && cfg.Upstreams[0].MaxTotalChildren != tc.total {
				t.Errorf("expected a total of %d, got %d", tc.total, cfg.Upstreams[0].MaxTotalChildren)
			}
		})
	}
}

// TestParseStdioCredential covers the uid a stdio child runs under. The file
// spells an unset credential as no uid and no gid, so a half-set pair has to be
// refused: a child keeping tailgate's uid contains nothing, and one whose gid
// falls through to zero runs in the root group.
func TestParseStdioCredential(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upstream upstream
		expected *Credential
		wantErr  bool
	}{
		{
			name:     "stdio without a credential",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files"},
		},
		{
			name:     "stdio with a uid and gid",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", UID: 570, GID: 570},
			expected: &Credential{UID: 570, GID: 570},
		},
		{
			name:     "stdio uid without a gid",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", UID: 570},
			wantErr:  true,
		},
		{
			name:     "stdio gid without a uid",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", GID: 570},
			wantErr:  true,
		},
		{
			name:     "stdio negative uid",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", UID: -1, GID: 570},
			wantErr:  true,
		},
		{
			name:     "stdio negative gid",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", UID: 570, GID: -1},
			wantErr:  true,
		},
		{
			name:     "stdio uid past a uid_t",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", UID: math.MaxUint32 + 1, GID: 570},
			wantErr:  true,
		},
		{
			name:     "http upstream with a uid",
			upstream: upstream{Name: "files", Transport: TransportHTTP, URL: "http://127.0.0.1:9000/mcp", UID: 570, GID: 570},
			wantErr:  true,
		},
		{
			name:     "http upstream without one",
			upstream: upstream{Name: "files", Transport: TransportHTTP, URL: "http://127.0.0.1:9000/mcp"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{tc.upstream},
			}
			cfg, err := d.parse()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if diff := cmp.Diff(tc.expected, cfg.Upstreams[0].Credential); diff != "" {
				t.Errorf("credential mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestFunnelPort(t *testing.T) {
	for _, tc := range []struct {
		name    string
		port    int
		wantErr bool
	}{
		{name: "https", port: 443},
		{name: "the alternate https port", port: 8443},
		{name: "the high port", port: 10000},
		{name: "unset", port: 0, wantErr: true},
		{name: "http", port: 80, wantErr: true},
		{name: "a port Funnel does not relay", port: 8080, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := FunnelPort(tc.port); (err != nil) != tc.wantErr {
				t.Fatalf("FunnelPort error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseLogLevel(t *testing.T) {
	const base = `{"node": {"hostname": "tailgate", "port": 443}%s}`
	cases := map[string]struct {
		field string
		want  slog.Level
	}{
		"omitted": {"", slog.LevelInfo},
		"trace":   {`, "log_level": "trace"`, LevelTrace},
		"debug":   {`, "log_level": "debug"`, slog.LevelDebug},
		"warn":    {`, "log_level": "warn"`, slog.LevelWarn},
		"error":   {`, "log_level": "error"`, slog.LevelError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadReader(strings.NewReader(fmt.Sprintf(base, tc.field)))
			if err != nil {
				t.Fatalf("LoadReader: %v", err)
			}
			if cfg.LogLevel != tc.want {
				t.Errorf("LogLevel = %v, want %v", cfg.LogLevel, tc.want)
			}
		})
	}

	for _, value := range []string{"TRACE", "verbose", "DEBUG-4"} {
		t.Run("rejects "+value, func(t *testing.T) {
			_, err := LoadReader(strings.NewReader(fmt.Sprintf(base, fmt.Sprintf(`, "log_level": %q`, value))))
			if err == nil || !strings.Contains(err.Error(), "log_level") {
				t.Fatalf("LoadReader(%q) error = %v, want a log_level refusal", value, err)
			}
		})
	}
}

func TestParseForwardedCaller(t *testing.T) {
	type forwards struct{ UserID, Identity bool }
	for _, tc := range []struct {
		name     string
		fields   string
		expected forwards
	}{
		{name: "neither by default"},
		{name: "user ID alone", fields: `, "forward_user_id": true`, expected: forwards{UserID: true}},
		{name: "identity alone", fields: `, "forward_identity": true`, expected: forwards{Identity: true}},
		{name: "both", fields: `, "forward_user_id": true, "forward_identity": true`, expected: forwards{UserID: true, Identity: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadReader(strings.NewReader(`{
				"node": {"hostname": "tailgate", "port": 443},
				"upstreams": [
					{"name": "rex", "transport": "http", "url": "http://127.0.0.1:9000/mcp"` + tc.fields + `},
					{"name": "files", "transport": "stdio", "command": "mcp-files"` + tc.fields + `},
				],
			}`))
			if err != nil {
				t.Fatalf("LoadReader: %v", err)
			}
			for _, u := range cfg.Upstreams {
				if got := (forwards{UserID: u.ForwardUserID, Identity: u.ForwardIdentity}); got != tc.expected {
					t.Errorf("%s forwards %+v, want %+v", u.Name, got, tc.expected)
				}
			}
		})
	}
}

// TestParseUpstreamSocket covers the Unix-domain sockets an HTTP upstream can
// be reached through. Like a url, a socket no dial could succeed on has to fail
// the load rather than every request.
func TestParseUpstreamSocket(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upstream upstream
		wantErr  bool
	}{
		{
			name:     "absolute path",
			upstream: upstream{Name: "sqlite", Transport: TransportHTTP, URL: "http://sqlite/mcp", Socket: "/tmp/sqlite-mcp/mcp.sock"},
		},
		{
			name:     "relative path",
			upstream: upstream{Name: "sqlite", Transport: TransportHTTP, URL: "http://sqlite/mcp", Socket: "sqlite-mcp/mcp.sock"},
			wantErr:  true,
		},
		{
			name:     "longer than sun_path",
			upstream: upstream{Name: "sqlite", Transport: TransportHTTP, URL: "http://sqlite/mcp", Socket: "/" + strings.Repeat("s", maxSocketPath)},
			wantErr:  true,
		},
		{
			name:     "tls over a local socket",
			upstream: upstream{Name: "sqlite", Transport: TransportHTTP, URL: "https://sqlite/mcp", Socket: "/tmp/sqlite-mcp/mcp.sock"},
			wantErr:  true,
		},
		{
			name:     "a url is still required",
			upstream: upstream{Name: "sqlite", Transport: TransportHTTP, Socket: "/tmp/sqlite-mcp/mcp.sock"},
			wantErr:  true,
		},
		{
			name:     "stdio upstream",
			upstream: upstream{Name: "files", Transport: TransportStdio, Command: "mcp-files", Socket: "/tmp/sqlite-mcp/mcp.sock"},
			wantErr:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{
				Node:      Node{Hostname: "tailgate", Port: 443},
				Upstreams: []upstream{tc.upstream},
			}
			cfg, err := d.parse()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parse error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && cfg.Upstreams[0].Socket != tc.upstream.Socket {
				t.Errorf("Socket = %q, want %q", cfg.Upstreams[0].Socket, tc.upstream.Socket)
			}
		})
	}
}
