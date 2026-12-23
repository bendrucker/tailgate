package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"hegel.dev/go/hegel"
)

// member is one name and value of a JSON object as written, in the order
// written, which is the form the properties below build bodies from and the
// reference readings take them apart into.
type member struct {
	name  string
	value string
}

// object renders members in order, taking each name and value as the JSON
// text it already is.
func object(members []member) string {
	parts := make([]string, len(members))
	for i, m := range members {
		parts[i] = m.name + ":" + m.value
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func quote(tb testing.TB, s string) string {
	tb.Helper()
	quoted, err := json.Marshal(s)
	if err != nil {
		tb.Fatalf("marshal %q: %v", s, err)
	}
	return string(quoted)
}

// respelled draws name with the case of one of its letters changed.
func respelled(ht *hegel.T, name string) string {
	var letters []int
	for i, r := range name {
		if unicode.IsLetter(r) {
			letters = append(letters, i)
		}
	}
	at := hegel.Draw(ht, hegel.SampledFrom(letters))
	flipped := unicode.ToUpper(rune(name[at]))
	if flipped == rune(name[at]) {
		flipped = unicode.ToLower(flipped)
	}
	return name[:at] + string(flipped) + name[at+1:]
}

func TestOneHostileTwistIsRefused(t *testing.T) {
	text := hegel.Text().MaxSize(20)
	illFormed := hegel.SampledFrom([]string{"\"\xff\"", "\"a\xc3\"", `"\ud800"`, `"\udc00\ud800"`, `"\ud83d tail"`})

	hegel.Test(t, func(ht *hegel.T) {
		method := hegel.Draw(ht, hegel.SampledFrom([]string{"tools/call", "prompts/get", "resources/read"}))
		name := hegel.Draw(ht, text)
		ht.Assume(utf8.ValidString(name))

		levels := map[string][]member{
			"_meta": {
				{quote(ht, MetaProtocolVersion), quote(ht, string(Rev20260728))},
			},
			"params": {
				{quote(ht, namedMethods[method]), quote(ht, name)},
				{`"arguments"`, `{}`},
			},
			"message": {
				{`"jsonrpc"`, `"2.0"`},
				{`"id"`, `1`},
				{`"method"`, quote(ht, method)},
			},
		}
		render := func() []byte {
			params := append([]member{{`"_meta"`, object(levels["_meta"])}}, levels["params"]...)
			return []byte(object(append([]member{{`"params"`, object(params)}}, levels["message"]...)))
		}

		header := http.Header{}
		header.Set(VersionHeader, string(Rev20260728))
		header.Set(MethodHeader, method)
		header.Set(NameHeader, base64Prefix+base64.StdEncoding.EncodeToString([]byte(name))+base64Suffix)
		if err := ValidateMirrored(header, render()); err != nil {
			ht.Fatalf("ValidateMirrored(%s) = %v, want nil", render(), err)
		}

		level := hegel.Draw(ht, hegel.SampledFrom([]string{"message", "params", "_meta"}))
		at := hegel.Draw(ht, hegel.Integers(0, len(levels[level])-1))
		target := levels[level][at]
		switch hegel.Draw(ht, hegel.SampledFrom([]string{"repeat", "respell", "ill-formed"})) {
		case "repeat":
			// Before or after the original, so neither a parser keeping the
			// first nor one keeping the last hides it.
			copied := member{target.name, hegel.Draw(ht, hegel.SampledFrom([]string{target.value, `"other"`, `null`}))}
			if hegel.Draw(ht, hegel.Booleans()) {
				levels[level] = append(levels[level], copied)
			} else {
				levels[level] = append([]member{copied}, levels[level]...)
			}
		case "respell":
			ht.Assume(target.name != `"arguments"`)
			twisted := member{respelled(ht, target.name), `"other"`}
			if hegel.Draw(ht, hegel.Booleans()) {
				levels[level][at] = twisted
			} else {
				levels[level] = append(levels[level], twisted)
			}
		case "ill-formed":
			ht.Assume(strings.HasPrefix(target.value, `"`))
			levels[level][at].value = hegel.Draw(ht, illFormed)
		}

		twisted := render()
		if got, err := ReadEnvelope(twisted); !errors.Is(err, ErrAmbiguousEnvelope) {
			ht.Fatalf("ReadEnvelope(%q) = %+v, %v, want %v", twisted, got, err, ErrAmbiguousEnvelope)
		}
		if err := ValidateMirrored(header, twisted); !errors.Is(err, ErrHeaderMismatch) {
			ht.Fatalf("ValidateMirrored(%q) = %v, want %v", twisted, err, ErrHeaderMismatch)
		}
	})
}

// A body the strict reader accepts must read the same to every parser, so
// three readings a downstream might take are held to one answer: the first
// member of a name, the last, and the last under case folding.
func TestAcceptedEnvelopesReadOneWay(t *testing.T) {
	// Each level draws a few members, mostly spelled exactly and mostly of the
	// type the member takes, so that a body is usually one twist away from
	// valid, in either direction.
	level := func(values map[string]hegel.Generator[string]) hegel.Generator[string] {
		var names []string
		for name := range values {
			names = append(names, name)
		}
		slices.Sort(names)
		return hegel.Map(hegel.Lists(hegel.Composite(func(tc hegel.TestCase) member {
			name := hegel.Draw(tc, hegel.SampledFrom(names))
			exact := quote(t, name)
			escaped := fmt.Sprintf(`"\u%04x%s`, name[0], exact[2:])
			spelling := hegel.Draw(tc, hegel.SampledFrom([]string{exact, exact, exact, exact, escaped, strings.ToUpper(exact)}))
			return member{spelling, hegel.Draw(tc, values[name])}
		})).MaxSize(4), object)
	}
	text := hegel.SampledFrom([]string{`"a"`, `"b"`, `"a"`, `"b"`, `"\u0061"`, `1`, `null`, `"\ud800"`, "\"\xff\""})
	metas := level(map[string]hegel.Generator[string]{
		MetaProtocolVersion: text,
		"other":             text,
	})
	params := level(map[string]hegel.Generator[string]{
		"name":      text,
		"uri":       text,
		"_meta":     metas,
		"arguments": hegel.Just(`{"name":"y","name":"z","Name":"\ud800"}`),
	})
	bodies := level(map[string]hegel.Generator[string]{
		"jsonrpc": hegel.Just(`"2.0"`),
		"id":      hegel.SampledFrom([]string{`1`, `"x"`, `null`}),
		"method":  text,
		"params":  hegel.OneOf(params, params, hegel.Just(`["a"]`)),
		"result":  hegel.Just(`{"method":"y","method":"z"}`),
	})

	hegel.Test(t, func(ht *hegel.T) {
		body := []byte(hegel.Draw(ht, bodies))
		got, err := ReadEnvelope(body)
		if err != nil {
			return
		}

		strict := reading{}
		for name, value := range map[string]string{
			"method": got.Method, "name": got.Name, "uri": got.URI, "version": got.ProtocolVersion,
		} {
			if value != "" {
				strict[name] = value
			}
		}
		for name, pick := range map[string]func([]member, string) (string, bool){
			"first member wins":              firstMember,
			"last member wins":               lastMember,
			"last member wins, folding case": lastMemberFolded,
		} {
			if reference := read(ht, body, pick); !reference.equal(strict) {
				ht.Fatalf("%s reads %q as %v, ReadEnvelope as %v", name, body, reference, strict)
			}
		}
	}, hegel.WithTestCases(500))
}

// reading is the method, name, uri, and version one parser takes from a body,
// holding only the members it found as non-empty strings.
type reading map[string]string

func (r reading) equal(other reading) bool {
	if len(r) != len(other) {
		return false
	}
	for name, value := range r {
		if got, ok := other[name]; !ok || got != value {
			return false
		}
	}
	return true
}

// read takes a body apart with pick choosing among the members of each object.
// Any other value where a string or object belongs is recorded as it was
// written, so a reading that finds one differs from a reading that finds none.
func read(tb testing.TB, body []byte, pick func([]member, string) (string, bool)) reading {
	tb.Helper()
	out := reading{}
	record := func(as string, in []member, name string) {
		raw, ok := pick(in, name)
		if !ok {
			return
		}
		var text string
		if err := json.Unmarshal([]byte(raw), &text); err != nil {
			text = "not a string: " + raw
		}
		if text != "" {
			out[as] = text
		}
	}

	message := split(tb, body)
	record("method", message, "method")
	params, _ := pick(message, "params")
	inner := split(tb, []byte(params))
	record("name", inner, "name")
	record("uri", inner, "uri")
	meta, _ := pick(inner, "_meta")
	record("version", split(tb, []byte(meta)), MetaProtocolVersion)
	return out
}

// split lists the members of a JSON object with their names decoded and their
// values as written. Anything but an object has none.
func split(tb testing.TB, raw []byte) []member {
	tb.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil
	}
	var members []member
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			tb.Fatalf("split %q: %v", raw, err)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			tb.Fatalf("split %q: %v", raw, err)
		}
		members = append(members, member{name.(string), string(value)})
	}
	return members
}

func firstMember(members []member, name string) (string, bool) {
	for _, m := range members {
		if m.name == name {
			return m.value, true
		}
	}
	return "", false
}

func lastMember(members []member, name string) (string, bool) {
	for _, m := range slices.Backward(members) {
		if m.name == name {
			return m.value, true
		}
	}
	return "", false
}

func lastMemberFolded(members []member, name string) (string, bool) {
	for _, m := range slices.Backward(members) {
		if strings.EqualFold(m.name, name) {
			return m.value, true
		}
	}
	return "", false
}
