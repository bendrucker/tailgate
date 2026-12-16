package resource

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChallenge(t *testing.T) {
	urls, err := NewURLs("tailgate.tail1234.ts.net", 443)
	if err != nil {
		t.Fatalf("NewURLs: %v", err)
	}

	for _, tc := range []struct {
		name     string
		upstream string
		opts     ChallengeOptions
		expected string
	}{
		{
			name:     "bare challenge",
			upstream: "github",
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github"`,
		},
		{
			name:     "invalid token",
			upstream: "github",
			opts:     ChallengeOptions{Error: "invalid_token"},
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github", error="invalid_token"`,
		},
		{
			name:     "quotes escaped",
			upstream: "github",
			opts:     ChallengeOptions{Error: `token "abc" rejected`},
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github", error="token \"abc\" rejected"`,
		},
		{
			name:     "backslash escaped",
			upstream: "github",
			opts:     ChallengeOptions{Error: `a\b`},
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github", error="a\\b"`,
		},
		{
			name:     "header injection dropped",
			upstream: "github",
			opts:     ChallengeOptions{Error: "invalid_token\r\nX-Evil: 1"},
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github", error="invalid_tokenX-Evil: 1"`,
		},
		{
			name:     "non ascii bytes dropped",
			upstream: "github",
			opts:     ChallengeOptions{Error: "caf\u00e9 rejected"},
			expected: `Bearer resource_metadata="https://tailgate.tail1234.ts.net/.well-known/oauth-protected-resource/mcp/github", error="caf rejected"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := urls.Challenge(tc.upstream, tc.opts); got != tc.expected {
				t.Errorf("expected %s, got %s", tc.expected, got)
			}
		})
	}
}

func TestChallengeOnNonDefaultPort(t *testing.T) {
	urls, err := NewURLs("tailgate.tail1234.ts.net", 8443)
	if err != nil {
		t.Fatalf("NewURLs: %v", err)
	}
	expected := `Bearer resource_metadata="https://tailgate.tail1234.ts.net:8443/.well-known/oauth-protected-resource/mcp/github"`
	if got := urls.Challenge("github", ChallengeOptions{}); got != expected {
		t.Errorf("expected %s, got %s", expected, got)
	}
}

// TestChallengeIsWritableHeader guards the sanitizing in quoteParam: net/http
// refuses to write a header value carrying control characters, which would turn
// a 401 into a dropped response.
func TestChallengeIsWritableHeader(t *testing.T) {
	urls, err := NewURLs("tailgate.tail1234.ts.net", 443)
	if err != nil {
		t.Fatalf("NewURLs: %v", err)
	}
	challenge := urls.Challenge("github", ChallengeOptions{Error: "bad\r\ninput\x00"})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	resp, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != challenge {
		t.Errorf("expected %s, got %s", challenge, got)
	}
}

// challengeParam extracts one quoted auth-param from a challenge value, the way
// a client reads resource_metadata back out.
func challengeParam(challenge, key string) (string, bool) {
	rest, ok := strings.CutPrefix(challenge, "Bearer ")
	if !ok {
		return "", false
	}
	for param := range strings.SplitSeq(rest, ", ") {
		name, value, ok := strings.Cut(param, "=")
		if !ok || name != key {
			continue
		}
		unquoted, ok := strings.CutPrefix(value, `"`)
		if !ok {
			return "", false
		}
		unquoted, ok = strings.CutSuffix(unquoted, `"`)
		if !ok {
			return "", false
		}
		return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(unquoted), true
	}
	return "", false
}
