package protocol

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
)

func TestDecodeValueRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		value := string(hegel.Draw(ht, hegel.Binary(0, 40)))
		encoded := base64Prefix + base64.StdEncoding.EncodeToString([]byte(value)) + base64Suffix
		if got, err := DecodeValue(encoded); err != nil || got != value {
			ht.Fatalf("DecodeValue(%q) = %q, %v, want %q", encoded, got, err, value)
		}

		if !strings.HasPrefix(value, base64Prefix) {
			if got, err := DecodeValue(value); err != nil || got != value {
				ht.Fatalf("DecodeValue(%q) = %q, %v, want it unchanged", value, got, err)
			}
		}

		cut := hegel.Draw(ht, hegel.Integers(len(base64Prefix), len(encoded)-1))
		if got, err := DecodeValue(encoded[:cut]); !errors.Is(err, ErrHeaderMismatch) {
			ht.Fatalf("DecodeValue(%q) = %q, %v, want %v", encoded[:cut], got, err, ErrHeaderMismatch)
		}
	})
}
