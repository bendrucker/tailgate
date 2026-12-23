package stdiotransport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"hegel.dev/go/hegel"
)

// rawJSONString quotes text the laxest way JSON allows: only the quote, the
// backslash, and the control characters are escaped, so everything else,
// U+2028 and U+2029 included, stands raw as a client is free to send it.
func rawJSONString(text string) string {
	var quoted strings.Builder
	quoted.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			quoted.WriteByte('\\')
			quoted.WriteRune(r)
		case r < 0x20:
			fmt.Fprintf(&quoted, `\u%04x`, r)
		default:
			quoted.WriteRune(r)
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}

func TestReencodeKeepsContentAndLeavesNoRawLineBreak(t *testing.T) {
	text := hegel.Text().MaxSize(24).ExcludeCategories([]string{"Cs"}).IncludeCharacters("\u2028\u2029\n\r\"\\<>&")

	hegel.Test(t, func(ht *hegel.T) {
		want := hegel.Draw(ht, text)
		line := []byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"message":` + rawJSONString(want) + `}}`)

		encoded, err := reencode(line)
		if err != nil {
			ht.Fatalf("reencode(%q): %v", line, err)
		}
		if bytes.ContainsAny(encoded, "\u2028\u2029\r\n") {
			ht.Fatalf("reencode(%q) left a raw line break: %q", line, encoded)
		}
		var envelope struct {
			Params struct {
				Message string `json:"message"`
			} `json:"params"`
		}
		if err := json.Unmarshal(encoded, &envelope); err != nil || envelope.Params.Message != want {
			ht.Fatalf("reencode(%q) decodes to %q, %v, want %q", line, envelope.Params.Message, err, want)
		}
		if again, err := reencode(encoded); err != nil || !bytes.Equal(again, encoded) {
			ht.Fatalf("reencode is not idempotent on %q: %q, %v", encoded, again, err)
		}

		// A control character standing raw inside the string is not JSON, and
		// nothing of such a line is passed on.
		control := hegel.Draw(ht, hegel.Characters().MaxCodepoint(0x1f))
		broken := bytes.Replace(line, []byte(`"message":"`), []byte(`"message":"`+control), 1)
		if encoded, err := reencode(broken); err == nil {
			ht.Fatalf("reencode(%q) = %q, want it refused", broken, encoded)
		}
	})
}

// A cancellation reaches exactly the requests in flight under the id it
// names, by type as well as by value, and never one named by its minted id.
func TestCancellationReachesOnlyTheCallersOwnRequests(t *testing.T) {
	ids := hegel.SampledFrom([]string{`1`, `2`, `"1"`, `"2"`, `"a"`, `1.0`, `9007199254740993`})

	hegel.Test(t, func(ht *hegel.T) {
		child := newScriptedChild(testLogger(), func(*scriptedChild, message) {})
		s := newTestSession()
		s.child = child

		minted := map[string][]string{}
		var carried []outbound
		for _, id := range hegel.Draw(ht, hegel.Lists(ids).MaxSize(6)) {
			msg, err := parseMessage(fmt.Appendf(nil, `{"jsonrpc":"2.0","id":%s,"method":"tools/call"}`, id))
			if err != nil {
				ht.Fatalf("parse a request under id %s: %v", id, err)
			}
			req, err := s.substitute(msg)
			if err != nil {
				ht.Fatalf("substitute: %v", err)
			}
			if _, err := s.await(req); err != nil {
				ht.Fatalf("await: %v", err)
			}
			minted[id] = append(minted[id], string(req.minted))
			carried = append(carried, req)
		}

		named := hegel.Draw(ht, ids)
		want := slices.Sorted(slices.Values(minted[named]))
		if len(carried) > 0 && hegel.Draw(ht, hegel.Booleans()) {
			// The hostile twist: a minted id read off the child, named directly.
			named = string(carried[hegel.Draw(ht, hegel.Integers(0, len(carried)-1))].minted)
			want = nil
		}

		cancel, err := parseMessage([]byte(cancelBody(named, "property")))
		if err != nil {
			ht.Fatalf("parse the cancellation of %s: %v", named, err)
		}
		for _, pass := range []string{"first", "second"} {
			if err := s.forward(cancel, testDeadline); err != nil {
				ht.Fatalf("forward the cancellation of %s: %v", named, err)
			}
			var got []string
			for _, sent := range child.messagesSent() {
				var envelope struct {
					Params struct {
						RequestID json.RawMessage `json:"requestId"`
					} `json:"params"`
				}
				if err := json.Unmarshal(sent.Line, &envelope); err != nil {
					ht.Fatalf("decode what the child was sent: %v", err)
				}
				got = append(got, string(envelope.Params.RequestID))
			}
			slices.Sort(got)
			// The second pass adds nothing: a request is cancelled once.
			if diff := cmp.Diff(want, got); diff != "" {
				ht.Fatalf("requests cancelled by naming %s after the %s pass (-want +got):\n%s", named, pass, diff)
			}
		}
	})
}
