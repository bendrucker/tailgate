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
	exact := []string{
		"authorization", "proxy-authorization", "cookie", "forwarded", "x-forwarded",
		"x-real-ip", "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip",
		"x-original-url", "x-rewrite-url",
		"remote-user", "x-remote-user", "x-remote-email", "x-remote-groups",
		"trailer",
	}
	prefixes := []string{
		"x-forwarded-", "x-tailgate-", "tailscale-",
		"x-auth-request-", "x-authenticated-", "x-webauth-",
		"x-goog-authenticated-user-", "x-amzn-oidc-", "x-ms-client-principal",
	}
	protocol := []string{
		"Mcp-Session-Id", "Mcp-Method", "Mcp-Name", "Mcp-Param-Region", "MCP-Protocol-Version",
		"Origin", "Accept", "Content-Type", "User-Agent", "Last-Event-ID",
	}
	// reserved is the reference: it folds a name the long way, one byte at a
	// time, so it shares nothing with the fold under test.
	reserved := func(name string) bool {
		folded := []byte(strings.ToLower(name))
		for i, b := range folded {
			if b == '_' {
				folded[i] = '-'
			}
		}
		return slices.Contains(exact, string(folded)) || slices.ContainsFunc(prefixes, func(prefix string) bool {
			return strings.HasPrefix(string(folded), prefix)
		})
	}
	suffix := hegel.FromRegex(`[A-Za-z0-9_-]{0,8}`, true)
	names := hegel.Composite(func(tc hegel.TestCase) string {
		name := hegel.Draw(tc, hegel.OneOf(
			hegel.SampledFrom(exact),
			hegel.Composite(func(tc hegel.TestCase) string {
				return hegel.Draw(tc, hegel.SampledFrom(prefixes)) + hegel.Draw(tc, suffix)
			}),
			hegel.SampledFrom(protocol),
			hegel.SampledFrom([]string{"Cookies", "X-Forwardedfor", "X-Tailgate", "Tailscale", "X-Remote", "Remote-Users", "X-Auth-Request"}),
			hegel.FromRegex(`[A-Za-z][A-Za-z0-9_-]{0,12}`, true),
		))
		// A name is respelled every way an upstream might fold back: any
		// letter in either case, any hyphen as an underscore.
		respelled := []byte(name)
		for i, b := range respelled {
			switch {
			case b == '-' && hegel.Draw(tc, hegel.Booleans()):
				respelled[i] = '_'
			case hegel.Draw(tc, hegel.Booleans()):
				respelled[i] = strings.ToUpper(name)[i]
			}
		}
		return string(respelled)
	})
	fields := hegel.Composite(func(tc hegel.TestCase) [2]string {
		return [2]string{hegel.Draw(tc, names), hegel.Draw(tc, hegel.FromRegex(`[ -~]{0,8}`, true))}
	})

	hegel.Test(t, func(ht *hegel.T) {
		req := &http.Request{Header: http.Header{}, Trailer: http.Header{}}
		want := http.Header{}
		for _, field := range hegel.Draw(ht, hegel.Lists(fields).MaxSize(8)) {
			// Written to the map directly, so the key keeps the spelling drawn
			// rather than the canonical one Add would give it.
			name, value := field[0], field[1]
			req.Header[name] = append(req.Header[name], value)
			req.Trailer[name] = append(req.Trailer[name], value)
			if !reserved(name) {
				want[name] = append(want[name], value)
			}
		}

		for _, pass := range []string{"first", "second"} {
			StripRequest(req)
			for name := range req.Header {
				if reserved(name) {
					ht.Fatalf("%q survived the %s strip", name, pass)
				}
			}
			if diff := cmp.Diff(want, req.Header); diff != "" {
				ht.Fatalf("header after the %s strip (-want +got):\n%s", pass, diff)
			}
			if len(req.Trailer) != 0 {
				ht.Fatalf("trailers after the %s strip: %v", pass, req.Trailer)
			}
		}
	})
}

func TestStripRequestKeepsProtocolHeaders(t *testing.T) {
	names := hegel.OneOf(
		hegel.SampledFrom([]string{"Mcp-Session-Id", "Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version", "Origin", "Accept", "Content-Type", "User-Agent"}),
		hegel.Map(hegel.FromRegex(`[A-Za-z0-9-]{1,12}`, true), func(s string) string { return "Mcp-Param-" + s }),
	)

	hegel.Test(t, func(ht *hegel.T) {
		req := &http.Request{Header: http.Header{}}
		want := http.Header{}
		for _, name := range hegel.Draw(ht, hegel.Lists(names).MaxSize(8)) {
			req.Header.Set(name, "value")
			want.Set(name, "value")
		}
		req.Header.Set("Authorization", "Bearer opaque-token")

		StripRequest(req)
		if diff := cmp.Diff(want, req.Header); diff != "" {
			ht.Fatalf("header after the strip (-want +got):\n%s", diff)
		}
	})
}
