package protocol

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestReadEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		expected Envelope
		err      error
	}{
		{
			name: "request",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{},` + meta + `}}`,
			expected: Envelope{
				JSONRPC:         "2.0",
				ID:              []byte("1"),
				Method:          "tools/call",
				Name:            "search",
				ProtocolVersion: string(Rev20260728),
			},
		},
		{
			name:     "notification has no id",
			body:     `{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///a"}}`,
			expected: Envelope{JSONRPC: "2.0", Method: "notifications/resources/updated", URI: "file:///a"},
		},
		{
			name:     "null id is present",
			body:     `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte("null"), Method: "ping"},
		},
		{
			name:     "id keeps the text its sender wrote",
			body:     `{"jsonrpc":"2.0","id": "\u0061b" ,"result":{}}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte(`"\u0061b"`)},
		},
		{
			name:     "array params mirror nothing",
			body:     `{"jsonrpc":"2.0","id":1,"method":"sum","params":[1,2]}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte("1"), Method: "sum"},
		},
		{
			name:     "null _meta declares nothing",
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":null}}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte("1"), Method: "tools/list"},
		},
		{
			// A JavaScript client serializes text cut mid character as a lone
			// surrogate escape, and what a tool makes of its arguments is not
			// tailgate's reading to police.
			name:     "arguments are the upstream's to read",
			body:     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"cut \ud83d","a":1,"a":2,"Name":"x"}}}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte("1"), Method: "tools/call", Name: "echo"},
		},
		{
			name:     "result is the caller's to read",
			body:     "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"method\":\"\xff\",\"Method\":1,\"id\":2,\"id\":3}}",
			expected: Envelope{JSONRPC: "2.0", ID: []byte("1")},
		},
		{
			name:     "names that only resemble a member are distinct",
			body:     `{"jsonrpc":"2.0","id":1,"method":"m","methods":1,"params":{"name":"n","names":2,"meta":{},"_meta":{"protocolVersion":"x"}}}`,
			expected: Envelope{JSONRPC: "2.0", ID: []byte("1"), Method: "m", Name: "n"},
		},
		{
			name: "method repeats",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "method repeats under an escape",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","m\u0065thod":"tools/list"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "id repeats",
			body: `{"jsonrpc":"2.0","id":1,"id":null,"method":"tools/call"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params repeats",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "member tailgate does not read repeats",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","extra":1,"extra":2}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "method respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "id respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "respelled member standing alone",
			body: `{"jsonrpc":"2.0","id":1,"METHOD":"tools/call"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			// Unicode case folding takes the Kelvin sign to k and the long s to
			// s, and encoding/json matches member names that way.
			name: "params respelled with a long s",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","param` + "\u017f" + `":{"name":"a"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params.name repeats",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo","name":"safe_tool"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params.name respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete","Name":"safe"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params.uri respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///a","URI":"file:///b"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "_meta respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_Meta":{}}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "protocol version repeats",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "protocol version respelled in another case",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolversion":"2025-11-25"}}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "method is not valid UTF-8",
			body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/\xff\"}",
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params.name is a lone surrogate",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"\ud800"}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "member name is not valid UTF-8",
			body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"\xff\":1}",
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "string id is not valid UTF-8",
			body: "{\"jsonrpc\":\"2.0\",\"id\":\"\xff\",\"method\":\"tools/list\"}",
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "null method",
			body: `{"jsonrpc":"2.0","id":1,"method":null}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "params.name is not a string",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "_meta is not an object",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":[]}}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "second message follows the first",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "batch",
			body: `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "truncated",
			body: `{"jsonrpc":"2.0","params":{"name":"a"`,
			err:  ErrAmbiguousEnvelope,
		},
		{
			name: "empty",
			body: ``,
			err:  ErrAmbiguousEnvelope,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadEnvelope([]byte(tc.body))
			if !errors.Is(err, tc.err) {
				t.Fatalf("expected error %v, got %v", tc.err, err)
			}
			if diff := cmp.Diff(tc.expected, got); diff != "" {
				t.Errorf("unexpected envelope (-want +got):\n%s", diff)
			}
		})
	}
}
