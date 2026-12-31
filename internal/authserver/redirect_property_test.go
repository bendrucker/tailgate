package authserver

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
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
		userinfo := hegel.Draw(ht, hegel.FromRegex(`[a-z0-9]{0,6}(:[a-z0-9]{0,6})?@`, true))
		others := []string{
			uri("https", path),
			uri("http", path+"x"),
			uri("http", "/x"+path),
			uri("HTTP", path),
			uri("http", path+"#"),
			uri("http", path+"#"+hegel.Draw(ht, hegel.FromRegex(`[a-z]{0,4}`, true))),
			strings.Replace(uri("http", path), "://", "://"+userinfo, 1),
		}
		if !strings.Contains(path, "?") {
			others = append(others, uri("http", path+"?"))
		}
		for _, other := range others {
			if got, ok := resolveRedirectURI(other, registered); ok {
				ht.Fatalf("resolveRedirectURI(%q, %q) = %q", other, registered, got)
			}
		}

		// The same path spelled with and without an escape is two paths.
		escaped, plain := []string{uri("http", "/a%2Fb"+path)}, uri("http", "/a/b"+path)
		if got, ok := resolveRedirectURI(plain, escaped); ok {
			ht.Fatalf("resolveRedirectURI(%q, %q) = %q", plain, escaped, got)
		}
		// Neither side of a match may carry userinfo, even the same userinfo.
		withUser := strings.Replace(uri("http", path), "://", "://"+userinfo, 1)
		otherPort := strings.Replace(uri("http", path), "://", "://"+userinfo, 1)
		if got, ok := resolveRedirectURI(otherPort, []string{withUser}); ok != (otherPort == withUser) {
			ht.Fatalf("resolveRedirectURI(%q, %q) = %q, %v", otherPort, withUser, got, ok)
		}
	})
}

// A link back to the client goes where the redirect URI does, with the error
// added, and is never rendered for a scheme the browser would run or open
// itself, however the scheme is cased.
func TestErrorLinkKeepsTheTargetAndRefusesUnsafeSchemes(t *testing.T) {
	targets := hegel.OneOf(
		hegel.FromRegex(`https://[a-z]{1,8}\.example(:[1-9][0-9]{0,3})?/[A-Za-z0-9]{0,8}(\?[a-z]=[a-z0-9]{0,4})?`, true),
		hegel.FromRegex(`http://(localhost|127\.0\.0\.1|\[::1\])(:[1-9][0-9]{0,3})?/[a-z]{0,8}`, true),
		hegel.FromRegex(`com\.example\.[a-z]{1,8}:/[a-z]{1,8}`, true),
	)
	server := &Server{origin: origin}
	unsafe := hegel.FromRegex(`(?i:javascript|data|vbscript|file|blob|about)`, true)

	hegel.Test(t, func(ht *hegel.T) {
		target := hegel.Draw(ht, targets)
		state := hegel.Draw(ht, hegel.Text().MaxSize(12))
		link, _, ok := server.errorLink(target, state, "invalid_request", "")
		if !ok {
			ht.Fatalf("errorLink(%q) offered no link", target)
		}
		parsed, err := url.Parse(string(link))
		if err != nil {
			ht.Fatalf("errorLink(%q) = %q: %v", target, link, err)
		}
		query := parsed.Query()
		if query.Get("error") != "invalid_request" || query.Get("state") != state || query.Get("iss") != origin {
			ht.Fatalf("errorLink(%q) = %q, which does not carry the error, the issuer, and state %q", target, link, state)
		}
		before, _, _ := strings.Cut(target, "?")
		if after, _, _ := strings.Cut(string(link), "?"); after != before {
			ht.Fatalf("errorLink(%q) = %q, which goes somewhere else", target, link)
		}

		_, rest, _ := strings.Cut(target, ":")
		twisted := hegel.Draw(ht, unsafe) + ":" + rest
		if link, _, ok := server.errorLink(twisted, state, "invalid_request", ""); ok {
			ht.Fatalf("errorLink(%q) = %q", twisted, link)
		}
	})
}
