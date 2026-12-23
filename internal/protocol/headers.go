package protocol

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"strings"
)

// The HTTP headers the streamable HTTP transport defines.
const (
	// VersionHeader carries the revision the request speaks.
	VersionHeader = "MCP-Protocol-Version"
	// MethodHeader mirrors the JSON-RPC method.
	MethodHeader = "Mcp-Method"
	// NameHeader mirrors params.name or params.uri, whichever names the thing
	// the method acts on.
	NameHeader = "Mcp-Name"
	// SessionHeader carried the session identifier through 2025-11-25.
	SessionHeader = "Mcp-Session-Id"
)

// ErrHeaderMismatch reports a request whose mirrored headers disagree with its
// body, or that omits one the revision requires. It maps to 400 and JSON-RPC
// error code [CodeHeaderMismatch].
//
// The mismatch is a security condition, not a formatting one: an intermediary
// that routes on the header while the server executes on the body can be made
// to disagree with itself, which is the attack the mirroring rules exist to
// close.
var ErrHeaderMismatch = errors.New("protocol: request headers do not match the body")

// CodeHeaderMismatch is the JSON-RPC error code for [ErrHeaderMismatch],
// allocated from the range the MCP specification reserves for itself.
const CodeHeaderMismatch = -32020

// HeaderError is a mismatch attributed to one header, so a refusal can name
// the header at fault without quoting the caller-supplied value it carried.
type HeaderError struct {
	// Header is the field that failed, or "" when the body itself was
	// unreadable and no single header can be blamed.
	Header string
	Detail string
}

func (e *HeaderError) Error() string {
	if e.Header == "" {
		return ErrHeaderMismatch.Error() + ": " + e.Detail
	}
	return ErrHeaderMismatch.Error() + ": " + e.Header + ": " + e.Detail
}

func (e *HeaderError) Unwrap() error { return ErrHeaderMismatch }

func mismatch(header, format string, args ...any) *HeaderError {
	return &HeaderError{Header: header, Detail: fmt.Sprintf(format, args...)}
}

// paramHeaderPrefix begins every header a server asks clients to mirror a tool
// argument into.
const paramHeaderPrefix = "Mcp-Param-"

// DroppedByConnection reports the first header the request's Connection field
// names that the checks on an MCP request read, or "" when it names none. Every
// Mcp-Param-* header is reported as the prefix, so the answer never carries
// caller-chosen text.
//
// A field listed in Connection is hop-by-hop, so an HTTP intermediary removes
// it before forwarding, as RFC 9110 section 7.6.1 has it do. Naming Mcp-Method
// there would have tailgate compare the header against the body and then relay
// the body without it, which makes every check on that header a check on
// something the upstream never sees. No client has a reason to list one of
// these, so the request is refused rather than forwarded in either shape.
func DroppedByConnection(header http.Header) string {
	for _, field := range header.Values("Connection") {
		for token := range strings.SplitSeq(field, ",") {
			token = textproto.TrimString(token)
			for _, name := range []string{VersionHeader, MethodHeader, NameHeader, SessionHeader, "Origin"} {
				if strings.EqualFold(token, name) {
					return name
				}
			}
			if len(token) >= len(paramHeaderPrefix) && strings.EqualFold(token[:len(paramHeaderPrefix)], paramHeaderPrefix) {
				return paramHeaderPrefix + "*"
			}
		}
	}
	return ""
}

// The sentinel wrapping a header value that could not be sent as plain ASCII.
const (
	base64Prefix = "=?base64?"
	base64Suffix = "?="
)

// The params._meta keys this revision carries per-request, in place of the
// initialize handshake that used to negotiate them once per session.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
)

// namedMethods maps each method that must carry Mcp-Name to the params field
// the header mirrors.
var namedMethods = map[string]string{
	"tools/call":     "name",
	"prompts/get":    "name",
	"resources/read": "uri",
}

// ValidateMirrored checks a request body against the headers that mirror it.
// It is the intermediary half of the streamable HTTP header contract: tailgate
// forwards both the headers and the body, so it must not pass on a pair that
// disagree even though the upstream is obliged to check them again.
//
// The Mcp-Param-* headers a server may ask clients to mirror tool arguments
// into are deliberately not checked. tailgate never sees a tool's inputSchema,
// so it cannot tell which argument a given one restates, and RFC 9110 has it
// forward an unrecognized field untouched.
//
// body must be the complete request body. Callers that have not buffered it
// cannot run this check, and must not claim to have run it.
func ValidateMirrored(header http.Header, body []byte) error {
	// A body that is not a JSON-RPC message fails the check rather than
	// skipping it: nothing downstream can be validated against it, and
	// forwarding it unchecked is the case the mirroring rules exist to prevent.
	// The same holds for one that reads two ways, since the comparison below
	// would vouch for whichever reading tailgate happened to take.
	msg, err := ReadEnvelope(body)
	if err != nil {
		return mismatch("", "body is not an unambiguous JSON-RPC message: %v", err)
	}
	if bytes.Equal(msg.ID, []byte("null")) {
		// JSON-RPC makes a message a notification by the absence of the id
		// member, so a null id is not one, and MCP does not allow it on a
		// request. Reading it as a notification would excuse from every
		// mirrored header a message the upstream may execute as a request.
		return mismatch("", "body id is null")
	}

	method, err := singleHeader(header, MethodHeader)
	if err != nil {
		return err
	}
	switch {
	case msg.Method == "":
		// A body carrying an id and no method is neither request nor
		// notification. Passing it on would hand the upstream a message no
		// mirrored header describes, which downstream reads as one the
		// intermediary vouched for.
		return mismatch(MethodHeader, "body carries no method")
	case method == "" && msg.ID == nil:
		// The revision requires the mirrored headers and the per-request
		// _meta on requests. It states neither for notifications, so an
		// unmirrored one is left alone rather than refused, and the version
		// check below does not apply to it either.
		return nil
	case method != msg.Method:
		return mismatch(MethodHeader, "header is %q, body method is %q", method, msg.Method)
	}

	version, err := singleHeader(header, VersionHeader)
	if err != nil {
		return err
	}
	if versionsComparable(version, msg.ProtocolVersion) && msg.ProtocolVersion != version {
		return mismatch(VersionHeader, "header is %q, body _meta declares %q", version, msg.ProtocolVersion)
	}

	field, named := namedMethods[msg.Method]
	if !named {
		return nil
	}
	name, err := decodedHeader(header, NameHeader)
	if err != nil {
		return err
	}
	expected := msg.Name
	if field == "uri" {
		expected = msg.URI
	}
	if name != expected {
		return mismatch(NameHeader, "header is %q, body params.%s is %q", name, field, expected)
	}
	return nil
}

// versionsComparable reports whether the header's revision and the body's
// _meta declaration are a pair that can disagree at all.
//
// Only 2026-07-28 carries the protocol version in params._meta, so a request
// of an older revision has no such member and its absence restates nothing.
// Clients of an older revision do send the mirrored method and name headers,
// which stay checked either way, and refusing those requests over a member
// their revision never defined rejects every call such a client makes.
//
// An absent declaration is still a mismatch once the header names a revision
// that requires one, and a header naming no revision tailgate recognizes is
// held to the comparison rather than excused by it.
func versionsComparable(header, body string) bool {
	if body != "" {
		return true
	}
	declared, err := Parse(header)
	return err != nil || declared.MirrorsHeaders()
}

// singleHeader reads a header that may appear at most once. A repeated header
// is a mismatch rather than a value to choose from: which copy an intermediary
// downstream would read is not decidable here.
func singleHeader(header http.Header, name string) (string, error) {
	values := header.Values(name)
	switch len(values) {
	case 0:
		return "", nil
	case 1:
		return values[0], nil
	default:
		return "", mismatch(name, "header appears %d times", len(values))
	}
}

// decodedHeader reads a header whose value may carry the Base64 sentinel,
// returning the value the body is compared against.
func decodedHeader(header http.Header, name string) (string, error) {
	value, err := singleHeader(header, name)
	if err != nil {
		return "", err
	}
	return DecodeValue(value)
}

// DecodeValue unwraps the Base64 sentinel a client uses for a header value
// that cannot be sent as plain ASCII. A value without the sentinel is its own
// decoding.
func DecodeValue(value string) (string, error) {
	encoded, ok := strings.CutPrefix(value, base64Prefix)
	if !ok {
		return value, nil
	}
	encoded, ok = strings.CutSuffix(encoded, base64Suffix)
	if !ok {
		return "", mismatch("", "%s sentinel is unterminated", base64Prefix)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", mismatch("", "header value is not valid base64: %v", err)
	}
	return string(decoded), nil
}
