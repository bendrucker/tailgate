package router

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/bendrucker/tailgate/internal/resource"
)

func TestResourceURLsRouteToTheirUpstream(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		fqdn := hegel.Draw(ht, hegel.FromRegex(`[A-Za-z][A-Za-z0-9]{0,8}\.[a-z0-9]{1,8}\.ts\.net\.?`, true))
		port := hegel.Draw(ht, hegel.SampledFrom([]int{443, 8443, 10000}))
		name := hegel.Draw(ht, hegel.FromRegex(`[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?`, true))
		urls, err := resource.NewURLs(fqdn, port)
		if err != nil {
			ht.Fatalf("NewURLs(%q, %d): %v", fqdn, port, err)
		}

		upstream := parse(ht, urls.ResourceURL(name))
		if got, ok := upstreamName(upstream); !ok || got != name {
			ht.Fatalf("upstreamName(%q) = %q, %v, want %q", upstream, got, ok, name)
		}
		if isMetadataPath(upstream) {
			ht.Fatalf("%q routes to metadata", upstream)
		}

		metadata := parse(ht, urls.MetadataURL(name))
		if got, ok := upstreamName(metadata); ok {
			ht.Fatalf("upstreamName(%q) = %q", metadata, got)
		}
		if !isMetadataPath(metadata) || metadata.Path != urls.MetadataPath(name) {
			ht.Fatalf("%q does not route to %q", metadata, urls.MetadataPath(name))
		}
	})
}

func TestRespelledPathsNeverReachAnUpstream(t *testing.T) {
	h := newHarness(t)
	h.grant("good", "42", "user@example.com", httpUpstream, stdioUpstream)
	segments := hegel.FromRegex(`[a-z0-9-]{1,8}`, true)

	hegel.Test(t, func(ht *hegel.T) {
		target := PathPrefix + hegel.Draw(ht, hegel.SampledFrom([]string{httpUpstream, stdioUpstream}))
		served := h.httpUp.count() + h.stdioUp.count()
		if resp := h.serve(post(target, "good")); resp.StatusCode != http.StatusOK {
			ht.Fatalf("%q: status = %d, want %d", target, resp.StatusCode, http.StatusOK)
		}
		if got := h.httpUp.count() + h.stdioUp.count(); got != served+1 {
			ht.Fatalf("%q: transports served %d requests, want 1", target, got-served)
		}

		at := hegel.Draw(ht, hegel.Integers(1, len(target)-1))
		slash := hegel.Draw(ht, hegel.SampledFrom([]int{0, strings.LastIndex(target, "/")}))
		respelled := hegel.Draw(ht, hegel.SampledFrom([]string{
			target[:at] + fmt.Sprintf("%%%02x", target[at]) + target[at+1:],
			target[:at] + strings.ToUpper(target[at:]),
			target[:slash] + "/" + target[slash:],
			target[:slash] + "/." + target[slash:],
			target[:slash] + "/" + hegel.Draw(ht, segments) + "/.." + target[slash:],
			target + "/",
			target + "/" + hegel.Draw(ht, segments),
			target + "%2f" + hegel.Draw(ht, segments),
		}))
		if resp := h.serve(post(respelled, "good")); resp.StatusCode != http.StatusNotFound {
			ht.Fatalf("%q: status = %d, want %d", respelled, resp.StatusCode, http.StatusNotFound)
		}
		if got := h.httpUp.count() + h.stdioUp.count(); got != served+1 {
			ht.Fatalf("%q reached a transport", respelled)
		}
	})
}

func parse(ht *hegel.T, raw string) *url.URL {
	parsed, err := url.Parse(raw)
	if err != nil {
		ht.Fatalf("Parse(%q): %v", raw, err)
	}
	return parsed
}
