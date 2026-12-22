package authserver

import (
	"fmt"
	"slices"
	"testing"

	"hegel.dev/go/hegel"
)

func TestResolveRedirectURIAgreesWithExactMatch(t *testing.T) {
	type registration struct{ origin, port, path string }
	ports := hegel.FromRegex(`(:[1-9][0-9]{0,3})?`, true)
	registrations := hegel.Composite(func(tc hegel.TestCase) registration {
		return registration{
			origin: hegel.Draw(tc, hegel.FromRegex(`https?://[a-z]{1,8}\.example`, true)),
			port:   hegel.Draw(tc, ports),
			path:   hegel.Draw(tc, hegel.FromRegex(`/[A-Za-z0-9]{0,8}(\?[a-z]=[a-z0-9]{0,4})?`, true)),
		}
	})

	hegel.Test(t, func(ht *hegel.T) {
		picks := hegel.Draw(ht, hegel.Lists(registrations).MinSize(1).MaxSize(4))
		registered := make([]string, 0, len(picks))
		for _, pick := range picks {
			registered = append(registered, pick.origin+pick.port+pick.path)
		}
		chosen := hegel.Draw(ht, hegel.SampledFrom(picks))
		requested := chosen.origin + chosen.port + chosen.path
		switch hegel.Draw(ht, hegel.SampledFrom([]string{"as registered", "other port", "edited"})) {
		case "other port":
			requested = chosen.origin + hegel.Draw(ht, ports) + chosen.path
		case "edited":
			at := hegel.Draw(ht, hegel.Integers(0, len(requested)))
			drop := hegel.Draw(ht, hegel.Integers(0, min(1, len(requested)-at)))
			insert := hegel.Draw(ht, hegel.FromRegex(`[ -~]{0,2}`, true))
			requested = requested[:at] + insert + requested[at+drop:]
		}

		got, ok := resolveRedirectURI(requested, registered)
		if want := slices.Contains(registered, requested); ok != want {
			ht.Fatalf("resolveRedirectURI(%q, %q) = %q, %v, want %v", requested, registered, got, ok, want)
		}
		if ok && got != requested {
			ht.Fatalf("resolveRedirectURI(%q, %q) = %q", requested, registered, got)
		}
	})
}

func TestResolveRedirectURIIgnoresOnlyTheLoopbackPort(t *testing.T) {
	ports := hegel.FromRegex(`(:[1-9][0-9]{0,3})?`, true)

	hegel.Test(t, func(ht *hegel.T) {
		host := hegel.Draw(ht, hegel.SampledFrom([]string{"localhost", "127.0.0.1", "[::1]"}))
		path := hegel.Draw(ht, hegel.FromRegex(`/[a-z0-9]{0,8}(\?[a-z]=[a-z0-9]{0,4})?`, true))
		uri := func(scheme, path string) string {
			return fmt.Sprintf("%s://%s%s%s", scheme, host, hegel.Draw(ht, ports), path)
		}
		registered := []string{uri("http", path)}

		requested := uri("http", path)
		if got, ok := resolveRedirectURI(requested, registered); !ok || got != requested {
			ht.Fatalf("resolveRedirectURI(%q, %q) = %q, %v", requested, registered, got, ok)
		}
		for _, other := range []string{uri("https", path), uri("http", path+"x"), uri("http", "/x"+path)} {
			if got, ok := resolveRedirectURI(other, registered); ok {
				ht.Fatalf("resolveRedirectURI(%q, %q) = %q", other, registered, got)
			}
		}
	})
}
