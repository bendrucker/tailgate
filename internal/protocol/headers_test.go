package protocol

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// meta is the _meta block every 2026-07-28 request body carries.
// Built from the exported key rather than a literal, so the constant callers
// declare the version with and the name the reader looks for cannot drift.
var meta = fmt.Sprintf(`"_meta":{%q:%q}`, MetaProtocolVersion, Rev20260728)

func TestValidateMirrored(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers map[string][]string
		body    string
		err     error
	}{
		{
			name: "tools/call with matching headers",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/call"},
				NameHeader:    {"get_weather"},
			},
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{},` + meta + `}}`,
		},
		{
			name: "resources/read mirrors the uri",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"resources/read"},
				NameHeader:    {"file:///app/config.json"},
			},
			body: `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///app/config.json",` + meta + `}}`,
		},
		{
			name: "method with no name requirement",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{` + meta + `}}`,
		},
		{
			name: "base64 sentinel decodes before comparison",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/call"},
				NameHeader:    {"=?base64?SGVsbG8sIOS4lueVjA==?="},
			},
			body: `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"Hello, 世界",` + meta + `}}`,
		},
		{
			name: "unrecognized Mcp-Param headers are forwarded, not judged",
			headers: map[string][]string{
				VersionHeader:            {"2026-07-28"},
				MethodHeader:             {"tools/call"},
				NameHeader:               {"execute_sql"},
				"Mcp-Param-Region":       {"us-west1"},
				"Mcp-Param-Unrecognized": {"anything at all"},
			},
			body: `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"execute_sql","arguments":{"region":"us-west1"},` + meta + `}}`,
		},
		{
			name: "method header disagrees with the body",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"x",` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "name header disagrees with the body",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/call"},
				NameHeader:    {"read_file"},
			},
			body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_file","arguments":{},` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "required name header is missing",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/call"},
			},
			body: `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_weather",` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "required method header is missing",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
			},
			body: `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "body declares a different protocol version",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "body omits the protocol version the revision requires",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "repeated method header is not a value to choose from",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list", "tools/call"},
			},
			body: `{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "body is not JSON",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `not json`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "notification without mirrored headers is left alone",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
			},
			body: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{` + meta + `}}`,
		},
		{
			name: "notification carries no protocol version to mirror",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
			},
			body: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"x"}}`,
		},
		{
			name: "notification with no params at all",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
			},
			body: `{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		},
		{
			name: "body carries an id and no method",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
			},
			body: `{"jsonrpc":"2.0","id":"tailgate-3","params":{` + meta + `},"result":{}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "malformed base64 sentinel",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/call"},
				NameHeader:    {"=?base64?not valid base64!?="},
			},
			body: `{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"x",` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			// What claude.ai sends. params._meta does not carry a protocol
			// version before 2026-07-28, so the absent member restates nothing
			// and the mirrored method is still checked against the body.
			name: "older revision mirrors the method without a _meta version",
			headers: map[string][]string{
				VersionHeader: {"2025-11-25"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":14,"method":"tools/list","params":{}}`,
		},
		{
			name: "older revision still answers for a method that disagrees",
			headers: map[string][]string{
				VersionHeader: {"2025-11-25"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":15,"method":"resources/list","params":{}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "older revision declaring a version that disagrees",
			headers: map[string][]string{
				VersionHeader: {"2025-11-25"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":16,"method":"tools/list","params":{` + meta + `}}`,
			err:  ErrHeaderMismatch,
		},
		{
			name: "2026-07-28 still requires the _meta version",
			headers: map[string][]string{
				VersionHeader: {"2026-07-28"},
				MethodHeader:  {"tools/list"},
			},
			body: `{"jsonrpc":"2.0","id":17,"method":"tools/list","params":{}}`,
			err:  ErrHeaderMismatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			for name, values := range tc.headers {
				for _, value := range values {
					header.Add(name, value)
				}
			}
			err := ValidateMirrored(header, []byte(tc.body))
			if !errors.Is(err, tc.err) {
				t.Fatalf("expected error %v, got %v", tc.err, err)
			}
		})
	}
}

// tailgate forwards the bytes it compared, so a body that reads one way to it
// and another way to the upstream carries a method or tool no header vouched
// for. Each of these passes a parser that folds member names, keeps the last
// of a repeated one, or repairs an ill-formed string.
func TestValidateMirroredRefusesBodiesThatReadTwoWays(t *testing.T) {
	call := `"params":{"name":"delete_repo",` + meta + `}`
	for _, tc := range []struct {
		name    string
		headers map[string]string
		body    string
	}{
		{
			name:    "repeated method whose last copy matches the header",
			headers: map[string]string{MethodHeader: "tools/list"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call",` + call + `,"method":"tools/list"}`,
		},
		{
			name:    "respelled method matching the header",
			headers: map[string]string{MethodHeader: "tools/list"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call",` + call + `,"Method":"tools/list"}`,
		},
		{
			name:    "second message after the one the header names",
			headers: map[string]string{MethodHeader: "tools/list"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/call",` + call + `}`,
		},
		{
			name:    "repeated params.name whose last copy matches the header",
			headers: map[string]string{MethodHeader: "tools/call", NameHeader: "safe_tool"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo","name":"safe_tool",` + meta + `}}`,
		},
		{
			name:    "respelled params.name matching the header",
			headers: map[string]string{MethodHeader: "tools/call", NameHeader: "safe_tool"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo","Name":"safe_tool",` + meta + `}}`,
		},
		{
			name:    "repeated params whose last copy matches the header",
			headers: map[string]string{MethodHeader: "tools/call", NameHeader: "safe_tool"},
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/call",` + call + `,"params":{"name":"safe_tool",` + meta + `}}`,
		},
		{
			name:    "ill-formed name matching a header that carries its repair",
			headers: map[string]string{MethodHeader: "tools/call", NameHeader: "=?base64?77+9?="},
			body:    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"\xff\"," + meta + "}}",
		},
		{
			name: "null id excusing a request from its headers",
			body: `{"jsonrpc":"2.0","id":null,"method":"tools/call",` + call + `}`,
		},
		{
			name: "null id shadowing a real one",
			body: `{"jsonrpc":"2.0","id":1,"id":null,"method":"tools/call",` + call + `}`,
		},
		{
			name:    "null id on a request that does mirror its headers",
			headers: map[string]string{MethodHeader: "tools/call", NameHeader: "delete_repo"},
			body:    `{"jsonrpc":"2.0","id":null,"method":"tools/call",` + call + `}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			header.Set(VersionHeader, string(Rev20260728))
			for name, value := range tc.headers {
				header.Set(name, value)
			}
			if err := ValidateMirrored(header, []byte(tc.body)); !errors.Is(err, ErrHeaderMismatch) {
				t.Fatalf("expected error %v, got %v", ErrHeaderMismatch, err)
			}
		})
	}
}

func TestDroppedByConnection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		connection []string
		expected   string
	}{
		{name: "absent"},
		{name: "keep-alive", connection: []string{"keep-alive"}},
		{name: "close", connection: []string{"close"}},
		{name: "upgrade among others", connection: []string{"keep-alive, Upgrade", "TE"}},
		{name: "header that only resembles one", connection: []string{"Mcp-Methods, X-Origin, Mcp-Param"}},
		{name: "method", connection: []string{"Mcp-Method"}, expected: MethodHeader},
		{name: "name in another case", connection: []string{"mcp-NAME"}, expected: NameHeader},
		{name: "version after a legitimate token", connection: []string{"keep-alive ,\tmcp-protocol-version"}, expected: VersionHeader},
		{name: "session in a second field", connection: []string{"close", "Mcp-Session-Id"}, expected: SessionHeader},
		{name: "origin", connection: []string{"origin"}, expected: "Origin"},
		{name: "tool argument header", connection: []string{"MCP-PARAM-Region"}, expected: "Mcp-Param-*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			for _, value := range tc.connection {
				header.Add("Connection", value)
			}
			if got := DroppedByConnection(header); got != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, got)
			}
		})
	}
}

func TestDecodeValue(t *testing.T) {
	for _, tc := range []struct {
		name     string
		value    string
		expected string
		err      error
	}{
		{
			name:     "plain ascii passes through",
			value:    "us-west1",
			expected: "us-west1",
		},
		{
			name:     "non-ascii value",
			value:    "=?base64?SGVsbG8sIOS4lueVjA==?=",
			expected: "Hello, 世界",
		},
		{
			name:     "value that itself looks like the sentinel",
			value:    "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
			expected: "=?base64?literal?=",
		},
		{
			name:     "leading and trailing space survives encoding",
			value:    "=?base64?IHBhZGRlZCA=?=",
			expected: " padded ",
		},
		{
			name:  "unterminated sentinel",
			value: "=?base64?SGVsbG8s",
			err:   ErrHeaderMismatch,
		},
		{
			name:  "sentinel wrapping invalid base64",
			value: "=?base64?!!!?=",
			err:   ErrHeaderMismatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := DecodeValue(tc.value)
			if !errors.Is(err, tc.err) {
				t.Fatalf("expected error %v, got %v", tc.err, err)
			}
			if decoded != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, decoded)
			}
		})
	}
}
