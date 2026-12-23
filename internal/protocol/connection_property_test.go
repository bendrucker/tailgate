package protocol

import (
	"net/http"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
)

func TestConnectionNamingAValidatedHeaderIsReported(t *testing.T) {
	benign := hegel.Lists(hegel.SampledFrom([]string{"keep-alive", "close", "Upgrade", "TE", "", "X-Trace"})).MaxSize(3)
	validated := hegel.SampledFrom([]string{VersionHeader, MethodHeader, NameHeader, SessionHeader, "Origin", "Mcp-Param-Region"})
	padding := hegel.SampledFrom([]string{"", " ", "\t", "  "})

	hegel.Test(t, func(ht *hegel.T) {
		tokens := hegel.Draw(ht, benign)
		header := http.Header{}
		header.Set("Connection", strings.Join(tokens, ","))
		if got := DroppedByConnection(header); got != "" {
			ht.Fatalf("DroppedByConnection(%q) = %q, want none", header["Connection"], got)
		}

		name := hegel.Draw(ht, validated)
		if hegel.Draw(ht, hegel.Booleans()) {
			name = strings.ToLower(name)
		} else if hegel.Draw(ht, hegel.Booleans()) {
			name = strings.ToUpper(name)
		}
		hostile := hegel.Draw(ht, padding) + name + hegel.Draw(ht, padding)
		at := hegel.Draw(ht, hegel.Integers(0, len(tokens)))
		tokens = append(tokens[:at:at], append([]string{hostile}, tokens[at:]...)...)
		// A proxy reads every Connection field line, so the token counts
		// wherever the line break falls.
		cut := hegel.Draw(ht, hegel.Integers(0, len(tokens)))
		header = http.Header{}
		for _, line := range [][]string{tokens[:cut], tokens[cut:]} {
			if len(line) > 0 {
				header.Add("Connection", strings.Join(line, ","))
			}
		}
		if got := DroppedByConnection(header); got == "" {
			ht.Fatalf("DroppedByConnection(%q) reports none", header["Connection"])
		}
	})
}
