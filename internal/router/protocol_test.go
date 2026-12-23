package router

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/protocol"
)

const statelessMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`

// statelessPost builds an authorized POST as a 2026-07-28 client sends it,
// with the standard headers already mirroring the body.
func statelessPost(token, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/mcp/"+httpUpstream, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(protocol.VersionHeader, string(protocol.Rev20260728))
	return req
}

func TestProtocolHeaderValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		headers map[string]string
		status  int
		reached bool
	}{
		{
			name:    "headers mirror the body",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search",` + statelessMeta + `}}`,
			headers: map[string]string{protocol.MethodHeader: "tools/call", protocol.NameHeader: "search"},
			status:  http.StatusOK,
			reached: true,
		},
		{
			name:    "method header names a different method than the body",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search",` + statelessMeta + `}}`,
			headers: map[string]string{protocol.MethodHeader: "tools/list"},
			status:  http.StatusBadRequest,
		},
		{
			name:    "name header names a different tool than the body",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all",` + statelessMeta + `}}`,
			headers: map[string]string{protocol.MethodHeader: "tools/call", protocol.NameHeader: "search"},
			status:  http.StatusBadRequest,
		},
		{
			name:    "required method header is absent",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + statelessMeta + `}}`,
			headers: nil,
			status:  http.StatusBadRequest,
		},
		{
			name:    "repeated method whose last copy matches the header",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all",` + statelessMeta + `},"method":"tools/list"}`,
			headers: map[string]string{protocol.MethodHeader: "tools/list"},
			status:  http.StatusBadRequest,
		},
		{
			name:    "respelled tool name matching the header",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all","Name":"search",` + statelessMeta + `}}`,
			headers: map[string]string{protocol.MethodHeader: "tools/call", protocol.NameHeader: "search"},
			status:  http.StatusBadRequest,
		},
		{
			name:    "null id on a request carrying no mirrored header",
			body:    `{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"delete_all",` + statelessMeta + `}}`,
			headers: nil,
			status:  http.StatusBadRequest,
		},
		{
			name:    "body declares a revision the header does not",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`,
			headers: map[string]string{protocol.MethodHeader: "tools/list"},
			status:  http.StatusBadRequest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			req := statelessPost("good", tc.body)
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			resp := h.serve(req)

			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if reached := h.httpUp.count() > 0; reached != tc.reached {
				t.Errorf("upstream reached = %v, want %v", reached, tc.reached)
			}
		})
	}
}

// A refusal a modern client cannot recognize as modern talks it into falling
// back to the initialize handshake this revision removed.
func TestProtocolRefusalsAreJSONRPC(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		body    string
		method  string
		code    int
	}{
		{
			name:    "header mismatch",
			version: string(protocol.Rev20260728),
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + statelessMeta + `}}`,
			method:  "prompts/list",
			code:    protocol.CodeHeaderMismatch,
		},
		{
			name:    "revision tailgate does not speak",
			version: "2099-01-01",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			code:    protocol.CodeUnsupportedProtocolVersion,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			req := statelessPost("good", tc.body)
			req.Header.Set(protocol.VersionHeader, tc.version)
			if tc.method != "" {
				req.Header.Set(protocol.MethodHeader, tc.method)
			}
			resp := h.serve(req)

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			assertRPCError(t, resp, tc.code)
		})
	}
}

// httputil.ReverseProxy deletes every header Connection names before it
// forwards, so a caller naming a header tailgate validated would have the
// upstream receive the body without it.
func TestConnectionNamingAValidatedHeaderIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name       string
		version    string
		connection string
		status     int
	}{
		{name: "method", version: string(protocol.Rev20260728), connection: "Mcp-Method", status: http.StatusBadRequest},
		{name: "name in another case", version: string(protocol.Rev20260728), connection: "keep-alive, mcp-name", status: http.StatusBadRequest},
		{name: "revision", version: string(protocol.Rev20260728), connection: "MCP-Protocol-Version", status: http.StatusBadRequest},
		{name: "tool argument header", version: string(protocol.Rev20260728), connection: "Mcp-Param-Region", status: http.StatusBadRequest},
		{name: "session on a stateful revision", version: "2025-11-25", connection: "Mcp-Session-Id", status: http.StatusBadRequest},
		{name: "origin on a stateful revision", version: "2025-11-25", connection: "close, Origin", status: http.StatusBadRequest},
		{name: "keep-alive", version: string(protocol.Rev20260728), connection: "keep-alive", status: http.StatusOK},
		{name: "close and upgrade", version: "2025-11-25", connection: "close, Upgrade", status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			req := post("/mcp/"+httpUpstream, "good")
			req.Header.Set(protocol.VersionHeader, tc.version)
			if tc.version == string(protocol.Rev20260728) {
				req = statelessPost("good", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search",`+statelessMeta+`}}`)
				req.Header.Set(protocol.MethodHeader, "tools/call")
				req.Header.Set(protocol.NameHeader, "search")
			}
			req.Header.Set("Connection", tc.connection)

			resp := h.serve(req)
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			refused := tc.status != http.StatusOK
			if refused {
				assertRPCError(t, resp, protocol.CodeInvalidRequest)
			}
			if reached := h.httpUp.count() > 0; reached == refused {
				t.Errorf("upstream reached = %v, want %v", reached, !refused)
			}
		})
	}
}

// A request of a revision with no mirroring rules, carrying no mirrored
// header, has no pair to compare, so its body is the transport's to read and
// the strict reading is not imposed on it here.
func TestUnmirroredLegacyBodyIsNotRead(t *testing.T) {
	h := newHarness(t)
	h.grant("good", "42", "user@example.com", httpUpstream)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"},"Method":"tools/list"}`
	req := httptest.NewRequest(http.MethodPost, "/mcp/"+httpUpstream, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set(protocol.VersionHeader, "2025-06-18")

	resp := h.serve(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if h.httpUp.count() != 1 {
		t.Errorf("upstream served %d requests, want 1", h.httpUp.count())
	}
}

// Resolving the revision from the first of several version headers would let a
// caller name one with no mirroring rules while the upstream reads the last and
// executes under them, so the request is refused rather than raced.
func TestRepeatedVersionHeaderIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared []string
	}{
		{
			name:     "legacy revision shadows the modern one",
			declared: []string{"2025-06-18", string(protocol.Rev20260728)},
		},
		{
			name:     "modern revision shadows the legacy one",
			declared: []string{string(protocol.Rev20260728), "2025-06-18"},
		},
		{
			name:     "same revision twice",
			declared: []string{string(protocol.Rev20260728), string(protocol.Rev20260728)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"real-tool",` + statelessMeta + `}}`
			req := statelessPost("good", body)
			req.Header.Del(protocol.VersionHeader)
			for _, declared := range tc.declared {
				req.Header.Add(protocol.VersionHeader, declared)
			}
			req.Header.Set(protocol.MethodHeader, "tools/list")
			req.Header.Set(protocol.NameHeader, "other-tool")

			resp := h.serve(req)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if h.httpUp.count() > 0 {
				t.Error("request reached the upstream")
			}
		})
	}
}

// An empty POST body backs no mirrored header, so the pair is still held to the
// contract rather than waved through for carrying nothing.
func TestEmptyPostBodyIsValidated(t *testing.T) {
	h := newHarness(t)
	h.grant("good", "42", "user@example.com", httpUpstream)

	req := httptest.NewRequest(http.MethodPost, "/mcp/"+httpUpstream, nil)
	req.Header.Set("Authorization", "Bearer good")
	req.Header.Set(protocol.VersionHeader, string(protocol.Rev20260728))
	req.Header.Set(protocol.MethodHeader, "tools/call")
	req.Header.Set(protocol.NameHeader, "anything")

	resp := h.serve(req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if h.httpUp.count() > 0 {
		t.Error("request reached the upstream")
	}
}

// A bodyless request has no pair that can disagree, so it reaches the
// transport that owes it a 405 rather than being refused as a mismatch.
func TestBodylessRequestSkipsHeaderValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
	}{
		{name: "standalone stream request", method: http.MethodGet},
		{name: "session termination request", method: http.MethodDelete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", stdioUpstream)

			req := httptest.NewRequest(tc.method, "/mcp/"+stdioUpstream, nil)
			req.Header.Set("Authorization", "Bearer good")
			req.Header.Set(protocol.VersionHeader, string(protocol.Rev20260728))

			resp := h.serve(req)
			if resp.StatusCode == http.StatusBadRequest {
				t.Fatalf("status = 400, want the transport's own answer")
			}
			if h.stdioUp.count() == 0 {
				t.Error("request never reached the transport")
			}
		})
	}
}

// The router binds any session id a caller presents, whatever revision the
// request claims to speak, so declaring the revision that dropped the header
// is no way to shed the binding.
func TestSessionBindingSurvivesAClaimedRevision(t *testing.T) {
	h := newHarness(t)
	h.grant("alice", "1", "alice@example.com", httpUpstream)
	h.grant("mallory", "2", "mallory@example.com", httpUpstream)

	mintSession(h, "live-session")
	opened := h.serve(post("/mcp/"+httpUpstream, "alice"))
	if opened.StatusCode != http.StatusOK {
		t.Fatalf("opening status = %d, want 200", opened.StatusCode)
	}

	body := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + statelessMeta + `}}`
	req := statelessPost("mallory", body)
	req.Header.Set(protocol.MethodHeader, "tools/list")
	req.Header.Set(SessionHeader, "live-session")

	resp := h.serve(req)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 for another identity's session", resp.StatusCode)
	}
}

// The revision that defines the mirrored headers is named by the caller, so a
// caller must not be able to carry a disagreeing pair past validation by
// declaring a revision that has no mirroring rules.
func TestMirroredHeadersAreValidatedUnderAnyDeclaredRevision(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
	}{
		{name: "no revision declared"},
		{name: "revision predating the mirroring rules", version: string(protocol.Rev20251125)},
		{name: "the revision that mirrors", version: string(protocol.Rev20260728)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.grant("good", "42", "user@example.com", httpUpstream)

			req := post("/mcp/"+httpUpstream, "good")
			if tc.version != "" {
				req.Header.Set(protocol.VersionHeader, tc.version)
			}
			req.Header.Set(protocol.MethodHeader, "tools/list")

			resp := h.serve(req)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", resp.StatusCode)
			}
			if h.httpUp.count() > 0 {
				t.Error("a request whose header and body disagree reached the upstream")
			}
		})
	}
}
