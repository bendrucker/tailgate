package proxy

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"hegel.dev/go/hegel"
)

func TestStripRequestKeepsOnlyWhatTheCallerMayState(t *testing.T) {
	exact := []string{"authorization", "proxy-authorization", "forwarded", "cookie", "x-real-ip", "x-original-url", "x-rewrite-url", "trailer"}
	prefixes := []string{"x-forwarded-", "x-tailgate-"}
	reserved := func(name string) bool {
		name = strings.ToLower(name)
		return slices.Contains(exact, name) || slices.ContainsFunc(prefixes, func(prefix string) bool {
			return strings.HasPrefix(name, prefix)
		})
	}
	suffix := hegel.FromRegex(`[A-Za-z0-9-]{0,8}`, true)
	names := hegel.Composite(func(tc hegel.TestCase) string {
		name := hegel.Draw(tc, hegel.OneOf(
			hegel.SampledFrom(exact),
			hegel.Map(suffix, func(s string) string { return "x-forwarded-" + s }),
			hegel.Map(suffix, func(s string) string { return "x-tailgate-" + s }),
			hegel.SampledFrom([]string{"Mcp-Session-Id", "Mcp-Method", "Content-Type", "Cookies", "X-Forwarded", "X-Tailgate"}),
			hegel.FromRegex(`[A-Za-z][A-Za-z0-9-]{0,12}`, true),
		))
		recased := []byte(name)
		for i := range recased {
			if hegel.Draw(tc, hegel.Booleans()) {
				recased[i] = strings.ToUpper(name)[i]
			}
		}
		return string(recased)
	})
	fields := hegel.Composite(func(tc hegel.TestCase) [2]string {
		return [2]string{hegel.Draw(tc, names), hegel.Draw(tc, hegel.FromRegex(`[ -~]{0,8}`, true))}
	})

	hegel.Test(t, func(ht *hegel.T) {
		req := &http.Request{Header: http.Header{}, Trailer: http.Header{}}
		want := http.Header{}
		for _, field := range hegel.Draw(ht, hegel.Lists(fields).MaxSize(8)) {
			req.Header.Add(field[0], field[1])
			req.Trailer.Add(field[0], field[1])
			if !reserved(field[0]) {
				want.Add(field[0], field[1])
			}
		}

		for _, pass := range []string{"first", "second"} {
			StripRequest(req)
			if diff := cmp.Diff(want, req.Header); diff != "" {
				ht.Fatalf("header after the %s strip (-want +got):\n%s", pass, diff)
			}
			if len(req.Trailer) != 0 {
				ht.Fatalf("trailers after the %s strip: %v", pass, req.Trailer)
			}
		}
	})
}
