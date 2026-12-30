package tlsingress

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hegel.dev/go/hegel"
)

// RequireHost admits a Host exactly when it is the public host and port,
// spelled in any case, with a trailing dot, or with the default port written
// out, and refuses one with any other character changed.
func TestRequireHostAdmitsOnlyThePublicOrigin(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	hegel.Test(t, func(ht *hegel.T) {
		host := hegel.Draw(ht, hegel.FromRegex(`[a-z][a-z0-9-]{0,8}\.example\.com`, true))
		port := hegel.Draw(ht, hegel.SampledFrom([]int{443, 8443}))
		h := RequireHost(host, port, ok)

		spelled := host
		if hegel.Draw(ht, hegel.Booleans()) {
			spelled = strings.ToUpper(spelled)
		}
		if hegel.Draw(ht, hegel.Booleans()) {
			spelled += "."
		}
		if port != 443 || hegel.Draw(ht, hegel.Booleans()) {
			spelled += ":" + map[int]string{443: "443", 8443: "8443"}[port]
		}
		admitted := hegel.Draw(ht, hegel.Booleans())
		if !admitted {
			at := hegel.Draw(ht, hegel.Integers(0, len(host)-1))
			twisted := host[:at] + hegel.Draw(ht, hegel.SampledFrom([]string{"x", "", "-", "_"})) + host[at+1:]
			if strings.EqualFold(twisted, host) {
				return
			}
			spelled = strings.Replace(spelled, host, twisted, 1)
			spelled = strings.Replace(spelled, strings.ToUpper(host), strings.ToUpper(twisted), 1)
		}

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = spelled
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Code == http.StatusNoContent; got != admitted {
			ht.Fatalf("RequireHost(%q, %d) with Host %q admitted = %v, want %v", host, port, spelled, got, admitted)
		}
	})
}
