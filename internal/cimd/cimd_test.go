package cimd

import (
	"errors"
	"strings"
	"testing"
)

func TestParseClientID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		valid bool
	}{
		{name: "https url with a path", raw: "https://claude.ai/oauth/client", valid: true},
		{name: "root path", raw: "https://example.com/"},
		{name: "port", raw: "https://example.com:8443/client.json", valid: true},
		{name: "query", raw: "https://example.com/client?v=2", valid: true},
		{name: "no path", raw: "https://example.com"},
		{name: "http", raw: "http://example.com/client"},
		{name: "userinfo", raw: "https://user:pass@example.com/client"},
		{name: "fragment", raw: "https://example.com/client#id"},
		{name: "empty fragment", raw: "https://example.com/client#"},
		{name: "single dot segment", raw: "https://example.com/./client"},
		{name: "double dot segment", raw: "https://example.com/a/../client"},
		{name: "no host", raw: "https:///client"},
		{name: "not a url", raw: "://"},
		{name: "empty", raw: ""},
		{name: "uppercase scheme", raw: "HTTPS://example.com/client"},
		{name: "internationalized host in its xn-- form", raw: "https://xn--bcher-kva.example/client", valid: true},
		{name: "percent-encoded host outside ASCII", raw: "https://b%C3%BCcher.example/client"},
		{name: "literal host outside ASCII", raw: "https://bücher.example/client"},
		{name: "escaped path", raw: "https://example.com/a%20client", valid: true},
		{name: "highest port", raw: "https://example.com:65535/client", valid: true},
		{name: "ipv6 host", raw: "https://[2606:4700::1]:8443/client", valid: true},
		{name: "escaped double dot segment", raw: "https://example.com/a/%2e%2e/client"},
		{name: "escaped single dot segment", raw: "https://example.com/%2E/client"},
		{name: "half escaped dot segment", raw: "https://example.com/a/.%2e/client"},
		{name: "dot segment behind an escaped slash", raw: "https://example.com/a%2F..%2Fclient"},
		{name: "uppercase host", raw: "https://Example.com/client"},
		{name: "empty port", raw: "https://example.com:/client"},
		{name: "empty port on an ipv6 host", raw: "https://[2606:4700::1]:/client"},
		{name: "port out of range", raw: "https://example.com:99999/client"},
		{name: "port zero", raw: "https://example.com:0/client"},
		{name: "zero padded port", raw: "https://example.com:0443/client"},
		{name: "escaped nul", raw: "https://example.com/client%00"},
		{name: "escaped line feed", raw: "https://example.com/a%0Aclient"},
		{name: "escaped delete", raw: "https://example.com/client%7f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseClientID(tc.raw)
			if tc.valid {
				if err != nil {
					t.Fatalf("ParseClientID(%q) = %v", tc.raw, err)
				}
				if parsed.String() != tc.raw {
					t.Errorf("parsed %q back to %q", tc.raw, parsed.String())
				}
				return
			}
			if !errors.Is(err, ErrInvalidClientID) {
				t.Errorf("ParseClientID(%q) = %v, want %v", tc.raw, err, ErrInvalidClientID)
			}
		})
	}
}

func TestParseDocument(t *testing.T) {
	const clientID = "https://claude.ai/oauth/client"
	for _, tc := range []struct {
		name   string
		body   string
		want   *Document
		reason string
	}{
		{
			name: "minimal document",
			body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`,
			want: &Document{
				ClientID:     clientID,
				ClientName:   "claude.ai",
				RedirectURIs: []string{"https://claude.ai/api/mcp/auth_callback"},
			},
		},
		{
			name: "full document",
			body: `{"client_id":"https://claude.ai/oauth/client","client_name":"Claude","client_uri":"https://claude.ai","logo_uri":"https://claude.ai/logo.png","redirect_uris":["https://claude.ai/api/mcp/auth_callback","http://localhost/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`,
			want: &Document{
				ClientID:                clientID,
				ClientName:              "Claude",
				ClientURI:               "https://claude.ai",
				RedirectURIs:            []string{"https://claude.ai/api/mcp/auth_callback", "http://localhost/callback"},
				TokenEndpointAuthMethod: "none",
			},
		},
		{
			name: "custom scheme redirect",
			body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["com.example.app:/callback"]}`,
			want: &Document{
				ClientID:     clientID,
				ClientName:   "claude.ai",
				RedirectURIs: []string{"com.example.app:/callback"},
			},
		},
		{
			name: "none among several auth methods",
			body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"],"token_endpoint_auth_method":"private_key_jwt"}`,
			want: &Document{
				ClientID:                clientID,
				ClientName:              "claude.ai",
				RedirectURIs:            []string{"https://claude.ai/cb"},
				TokenEndpointAuthMethod: "private_key_jwt",
			},
		},
		{name: "not json", body: `<html>`, reason: "invalid character"},
		{name: "client id mismatch", body: `{"client_id":"https://claude.ai/oauth/other","redirect_uris":["https://claude.ai/cb"]}`, reason: "client_id does not match"},
		{name: "client id missing", body: `{"redirect_uris":["https://claude.ai/cb"]}`, reason: "client_id does not match"},
		{name: "client secret", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"client_secret":"s"}`, reason: "client secret"},
		{name: "client secret expiry", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"client_secret_expires_at":0}`, reason: "client secret"},
		{name: "secret auth method", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"client_secret_basic"}`, reason: "token_endpoint_auth_method"},
		{name: "key auth method alone", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"private_key_jwt"}`, reason: "token_endpoint_auth_method"},
		{name: "auth methods without none", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_methods_supported":["private_key_jwt"]}`, reason: "token_endpoint_auth_methods_supported"},
		{name: "empty auth methods", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_methods_supported":[]}`, reason: "token_endpoint_auth_methods_supported"},
		{name: "no redirect uris", body: `{"client_id":"https://claude.ai/oauth/client"}`, reason: "redirect_uris is required"},
		{name: "empty redirect uris", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":[]}`, reason: "redirect_uris is required"},
		{name: "relative redirect uri", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["/callback"]}`, reason: "must be absolute"},
		{name: "redirect uri with fragment", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://claude.ai/cb#x"]}`, reason: "fragment"},
		{name: "redirect uri host outside ASCII", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["https://b%C3%BCcher.example/cb"]}`, reason: "ASCII"},
		{name: "javascript redirect uri", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["javascript:alert(1)//"]}`, reason: "javascript scheme"},
		{name: "data redirect uri", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["DATA:text/html,x"]}`, reason: "data scheme"},
		{name: "file redirect uri", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["file:///etc/passwd"]}`, reason: "file scheme"},
		{name: "plain http redirect uri", body: `{"client_id":"https://claude.ai/oauth/client","redirect_uris":["http://claude.ai/cb"]}`, reason: "loopback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parseDocument(clientID, []byte(tc.body))
			if tc.want != nil {
				if err != nil {
					t.Fatalf("parseDocument: %v", err)
				}
				assertDocument(t, tc.want, doc)
				return
			}
			if !errors.Is(err, ErrInvalidDocument) {
				t.Fatalf("parseDocument error = %v, want %v", err, ErrInvalidDocument)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("error %q does not name %q", err, tc.reason)
			}
		})
	}
}

// An origin chooses what its answer says, and the authorization server logs
// the error, so an error quotes only a bounded part of it.
func TestParseDocumentErrorsAreBounded(t *testing.T) {
	const clientID = "https://claude.ai/oauth/client"
	long := strings.Repeat("a", maxDocumentBytes/2)
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "redirect uri", body: `{"client_id":"` + clientID + `","redirect_uris":["http://` + long + `/cb"]}`},
		{name: "unparseable redirect uri", body: `{"client_id":"` + clientID + `","redirect_uris":["https://` + long + `/%zz"]}`},
		{name: "auth method", body: `{"client_id":"` + clientID + `","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"` + long + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseDocument(clientID, []byte(tc.body))
			if !errors.Is(err, ErrInvalidDocument) {
				t.Fatalf("parseDocument error = %v, want %v", err, ErrInvalidDocument)
			}
			if got := len(err.Error()); got > 4*maxExcerptBytes {
				t.Errorf("error is %d bytes", got)
			}
		})
	}
}

func TestDisplayName(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{name: "plain", in: "Claude", want: "Claude"},
		{name: "other scripts", in: "クロード 🤖", want: "クロード 🤖"},
		{name: "line breaks", in: "Claude\r\nApproved by IT", want: "ClaudeApproved by IT"},
		{name: "right to left override", in: "\u202Eia.edualc", want: "ia.edualc"},
		{name: "isolates and marks", in: "\u2066Cl\u200Fau\u061Cde\u2069", want: "Claude"},
		{name: "surrounding space", in: "  Claude \t", want: "Claude"},
		{name: "only controls", in: "\u202E\x00\x7f", want: ""},
		{name: "too long", in: strings.Repeat("é", maxClientNameRunes+50), want: strings.Repeat("é", maxClientNameRunes)},
		{name: "cut at a space", in: strings.Repeat("a", maxClientNameRunes-1) + " b", want: strings.Repeat("a", maxClientNameRunes-1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayName(tc.in); got != tc.want {
				t.Errorf("displayName(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// A name that is nothing once cleaned falls back to the host, like a
// document that names none.
func TestParseDocumentCleansTheClientName(t *testing.T) {
	const clientID = "https://claude.ai/oauth/client"
	for name, want := range map[string]string{
		`Clau\u202Ede\n`: "Claude",
		`\u202E\u0000`:   "claude.ai",
	} {
		doc, err := parseDocument(clientID, []byte(`{"client_id":"`+clientID+`","client_name":"`+name+`","redirect_uris":["https://claude.ai/cb"]}`))
		if err != nil {
			t.Fatalf("parseDocument: %v", err)
		}
		if doc.ClientName != want {
			t.Errorf("client_name %s = %q, want %q", name, doc.ClientName, want)
		}
	}
}

func assertDocument(t *testing.T, want, got *Document) {
	t.Helper()
	if got.ClientID != want.ClientID || got.ClientName != want.ClientName || got.ClientURI != want.ClientURI || got.TokenEndpointAuthMethod != want.TokenEndpointAuthMethod {
		t.Errorf("document = %+v, want %+v", got, want)
	}
	if strings.Join(got.RedirectURIs, " ") != strings.Join(want.RedirectURIs, " ") {
		t.Errorf("redirect_uris = %v, want %v", got.RedirectURIs, want.RedirectURIs)
	}
}
