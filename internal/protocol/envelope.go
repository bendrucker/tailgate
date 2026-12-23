package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrAmbiguousEnvelope reports a body that is not one JSON-RPC message with a
// single reading of the members tailgate acts on.
var ErrAmbiguousEnvelope = errors.New("protocol: JSON-RPC message is malformed or ambiguous")

// Envelope is the part of a JSON-RPC message tailgate reads: the members that
// classify and correlate it, and the ones the mirrored headers restate.
type Envelope struct {
	// JSONRPC is the jsonrpc member, or "" when the message has none.
	JSONRPC string
	// ID is the id member exactly as the sender wrote it, or nil when the
	// message has none. A null id is present, and reads as the bytes "null".
	ID []byte
	// Method is the method member, or "" when the message has none.
	Method string
	// Name and URI are params.name and params.uri, or "" where params is not an
	// object or lacks the member.
	Name string
	URI  string
	// ProtocolVersion is what params._meta declares under
	// [MetaProtocolVersion], or "" when it declares nothing.
	ProtocolVersion string
}

// The member names tailgate reads at each level of a message. A name that
// matches one of these in everything but case is refused, since a parser that
// folds case would read it as the member and one that does not would skip it.
var (
	envelopeMembers = []string{"jsonrpc", "id", "method", "params", "error"}
	paramsMembers   = []string{"name", "uri", "_meta"}
	metaMembers     = []string{MetaProtocolVersion, MetaClientCapabilities}
)

// ReadEnvelope reads a JSON-RPC message the one way every parser downstream
// would.
//
// tailgate forwards the bytes it was given, not what it decoded from them, so a
// body two parsers can read differently lets a caller show tailgate one message
// and the upstream another. JSON leaves exactly that open: which of two members
// with one name wins, whether Method is method, and what an ill-formed string
// decodes to are each the parser's choice. The envelope is therefore read with
// none of the choices available. In the message object, in params, and in
// params._meta, a repeated member name is refused, as is one differing only by
// case from a name tailgate reads, and every member name and every string read
// into the [Envelope] must be well-formed UTF-8 with no lone surrogate.
//
// The strictness stops at what tailgate reads. Tool arguments and results are
// the upstream's to interpret, and a client that serializes text cut mid
// character sends a lone surrogate there without meaning anything by it.
func ReadEnvelope(body []byte) (Envelope, error) {
	// The decoder's own duplicate-name and UTF-8 checks cover the whole
	// document or none of it, so they are off and the levels tailgate reads
	// are checked here instead.
	decoder := jsontext.NewDecoder(bytes.NewReader(body),
		jsontext.AllowDuplicateNames(true),
		jsontext.AllowInvalidUTF8(true),
	)
	if decoder.PeekKind() != jsontext.KindBeginObject {
		return Envelope{}, ambiguous("message is not a JSON object")
	}

	var msg Envelope
	err := readMembers(decoder, "the message", envelopeMembers, func(name string) (bool, error) {
		var err error
		switch name {
		case "jsonrpc":
			msg.JSONRPC, err = readString(decoder, name)
		case "method":
			msg.Method, err = readString(decoder, name)
		case "id":
			msg.ID, err = readID(decoder)
		case "params":
			err = readParams(decoder, &msg)
		default:
			return false, nil
		}
		return true, err
	})
	if err != nil {
		return Envelope{}, err
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return Envelope{}, ambiguous("data follows the message")
	}
	return msg, nil
}

// readParams reads the mirrored members out of params. JSON-RPC permits array
// params, and a method with no arguments may omit them, so anything but an
// object simply mirrors nothing.
func readParams(decoder *jsontext.Decoder, msg *Envelope) error {
	if decoder.PeekKind() != jsontext.KindBeginObject {
		return skip(decoder)
	}
	return readMembers(decoder, "params", paramsMembers, func(name string) (bool, error) {
		var err error
		switch name {
		case "name":
			msg.Name, err = readString(decoder, "params.name")
		case "uri":
			msg.URI, err = readString(decoder, "params.uri")
		case "_meta":
			err = readMeta(decoder, msg)
		default:
			return false, nil
		}
		return true, err
	})
}

func readMeta(decoder *jsontext.Decoder, msg *Envelope) error {
	if kind := decoder.PeekKind(); kind == jsontext.KindNull {
		return skip(decoder)
	} else if kind != jsontext.KindBeginObject {
		return ambiguous("params._meta is not an object")
	}
	return readMembers(decoder, "params._meta", metaMembers, func(name string) (bool, error) {
		if name != MetaProtocolVersion {
			return false, nil
		}
		var err error
		msg.ProtocolVersion, err = readString(decoder, "params._meta protocol version")
		return true, err
	})
}

// readMembers walks the object the decoder is positioned at, holding its
// member names to the rules [ReadEnvelope] states. read consumes the value of a
// member it recognizes and reports whether it did. The rest are skipped.
func readMembers(decoder *jsontext.Decoder, where string, known []string, read func(name string) (bool, error)) error {
	if _, err := decoder.ReadToken(); err != nil {
		return malformed(err)
	}
	seen := map[string]struct{}{}
	for decoder.PeekKind() != jsontext.KindEndObject {
		raw, err := decoder.ReadValue()
		if err != nil {
			return malformed(err)
		}
		name, err := unquote(raw)
		if err != nil {
			return ambiguous("a member name in %s is not well-formed UTF-8", where)
		}
		if _, repeated := seen[name]; repeated {
			return ambiguous("a member name repeats in %s", where)
		}
		seen[name] = struct{}{}
		for _, member := range known {
			if name != member && strings.EqualFold(name, member) {
				return ambiguous("a member name in %s differs from %q only by case", where, member)
			}
		}

		consumed, err := read(name)
		if err != nil {
			return err
		}
		if !consumed {
			if err := skip(decoder); err != nil {
				return err
			}
		}
	}
	if _, err := decoder.ReadToken(); err != nil {
		return malformed(err)
	}
	return nil
}

// readString reads a member that must be a string. Null is refused with every
// other type: tailgate would read it as the member being absent, and nothing
// obliges the upstream to.
func readString(decoder *jsontext.Decoder, member string) (string, error) {
	if decoder.PeekKind() != jsontext.KindString {
		return "", ambiguous("%s is not a string", member)
	}
	raw, err := decoder.ReadValue()
	if err != nil {
		return "", malformed(err)
	}
	value, err := unquote(raw)
	if err != nil {
		return "", ambiguous("%s is not well-formed UTF-8", member)
	}
	return value, nil
}

// readID reads the id as written. Only a string id is held to well-formed
// UTF-8: it is the one form whose decoding an id's identity depends on.
func readID(decoder *jsontext.Decoder) ([]byte, error) {
	kind := decoder.PeekKind()
	raw, err := decoder.ReadValue()
	if err != nil {
		return nil, malformed(err)
	}
	if kind == jsontext.KindString {
		if _, err := unquote(raw); err != nil {
			return nil, ambiguous("id is not well-formed UTF-8")
		}
	}
	return bytes.Clone(raw), nil
}

func skip(decoder *jsontext.Decoder) error {
	if err := decoder.SkipValue(); err != nil {
		return malformed(err)
	}
	return nil
}

// unquote decodes a JSON string, failing on the invalid UTF-8 and lone
// surrogates the decoder was told to let through.
func unquote(raw jsontext.Value) (string, error) {
	decoded, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func ambiguous(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrAmbiguousEnvelope, fmt.Sprintf(format, args...))
}

func malformed(err error) error {
	return fmt.Errorf("%w: %w", ErrAmbiguousEnvelope, err)
}
