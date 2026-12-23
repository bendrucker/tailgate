package cimd

import (
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/google/go-cmp/cmp"
	"hegel.dev/go/hegel"
)

const (
	hostPattern    = `[a-z]([a-z0-9-]{0,8}[a-z0-9])?(\.[a-z]{2,6}){1,2}`
	segmentPattern = `[A-Za-z0-9_~-]{1,10}`
)

type clientURL struct {
	scheme, userinfo, host, port, path, query, fragment string
}

func (u clientURL) String() string {
	return u.scheme + "://" + u.userinfo + u.host + u.port + u.path + u.query + u.fragment
}

func clientURLs() hegel.Generator[clientURL] {
	return hegel.Composite(func(tc hegel.TestCase) clientURL {
		segments := hegel.Draw(tc, hegel.Lists(hegel.FromRegex(segmentPattern, true)).MinSize(1).MaxSize(4))
		return clientURL{
			scheme: "https",
			host:   hegel.Draw(tc, hegel.FromRegex(hostPattern, true)),
			port:   hegel.Draw(tc, hegel.FromRegex(`(:[1-9][0-9]{0,3})?`, true)),
			path:   "/" + strings.Join(segments, "/"),
			query:  hegel.Draw(tc, hegel.FromRegex(`(\?[a-z]{1,5}=[a-z0-9]{0,5})?`, true)),
		}
	})
}

// nonASCIIHosts puts one letter from another script into host, written as it
// is or percent-encoded.
func nonASCIIHosts(host string) hegel.Generator[string] {
	return hegel.Composite(func(tc hegel.TestCase) string {
		at := hegel.Draw(tc, hegel.Integers(0, len(host)))
		letter := hegel.Draw(tc, hegel.SampledFrom([]string{"а", "е", "ο", "ü", "ı"}))
		if hegel.Draw(tc, hegel.Booleans()) {
			letter = url.PathEscape(letter)
		}
		return host[:at] + letter + host[at:]
	})
}

// clientNames are names a document can claim and see shown unchanged: no
// control or format characters, and no space to trim at either end.
func clientNames() hegel.Generator[string] {
	return hegel.Text().MinSize(1).MaxSize(20).ExcludeCategories([]string{"Cc", "Cf", "Cs", "Zs", "Zl", "Zp"})
}

func TestParseClientIDAcceptsOnlyUntwistedURLs(t *testing.T) {
	twists := map[string]func(*hegel.T, *clientURL){
		"scheme": func(ht *hegel.T, u *clientURL) {
			u.scheme = hegel.Draw(ht, hegel.SampledFrom([]string{"http", "HTTPS", "ftp", "javascript", ""}))
		},
		"userinfo": func(ht *hegel.T, u *clientURL) {
			u.userinfo = hegel.Draw(ht, hegel.FromRegex(`[a-z0-9.]{0,8}(:[a-z0-9]{0,8})?@`, true))
		},
		"no host": func(_ *hegel.T, u *clientURL) { u.host = "" },
		"host outside ASCII": func(ht *hegel.T, u *clientURL) {
			u.host = hegel.Draw(ht, nonASCIIHosts(u.host))
		},
		"no path": func(ht *hegel.T, u *clientURL) {
			u.path = hegel.Draw(ht, hegel.SampledFrom([]string{"", "/"}))
		},
		"dot segment": func(ht *hegel.T, u *clientURL) {
			segments := strings.Split(u.path, "/")
			at := hegel.Draw(ht, hegel.Integers(1, len(segments)))
			dots := hegel.Draw(ht, hegel.SampledFrom([]string{".", ".."}))
			u.path = strings.Join(slices.Insert(segments, at, dots), "/")
		},
		"escaped dot segment": func(ht *hegel.T, u *clientURL) {
			segments := strings.Split(u.path, "/")
			at := hegel.Draw(ht, hegel.Integers(1, len(segments)))
			dots := hegel.Draw(ht, hegel.FromRegex(`(\.|%2[eE]){1,2}`, true))
			u.path = strings.Join(slices.Insert(segments, at, dots), "/")
		},
		"dot segment behind an escaped slash": func(ht *hegel.T, u *clientURL) {
			u.path += hegel.Draw(ht, hegel.FromRegex(`%2[fF]\.{1,2}(%2[fF][a-z]{0,4})?`, true))
		},
		"uppercase host": func(ht *hegel.T, u *clientURL) {
			at := hegel.Draw(ht, hegel.Integers(0, len(u.host)-1))
			upper := u.host[:at] + strings.ToUpper(u.host[at:at+1]) + u.host[at+1:]
			if upper == u.host {
				upper = "X" + u.host
			}
			u.host = upper
		},
		"port": func(ht *hegel.T, u *clientURL) {
			u.port = ":" + hegel.Draw(ht, hegel.FromRegex(`|0[0-9]{0,4}|6553[6-9]|[1-9][0-9]{5,8}`, true))
		},
		"escaped control byte": func(ht *hegel.T, u *clientURL) {
			u.path += hegel.Draw(ht, hegel.FromRegex(`%([01][0-9a-fA-F]|7[fF])`, true))
		},
		"fragment": func(ht *hegel.T, u *clientURL) {
			u.fragment = hegel.Draw(ht, hegel.FromRegex(`#[a-z0-9/]{0,8}`, true))
		},
		"unescaped path": func(ht *hegel.T, u *clientURL) {
			u.path += hegel.Draw(ht, hegel.SampledFrom([]string{" ", "\"", "<", "^", "é"}))
		},
		"control byte": func(ht *hegel.T, u *clientURL) {
			u.path += hegel.Draw(ht, hegel.Characters().MaxCodepoint(0x1f))
		},
	}
	names := slices.Sorted(maps.Keys(twists))

	hegel.Test(t, func(ht *hegel.T) {
		u := hegel.Draw(ht, clientURLs())
		parsed, err := ParseClientID(u.String())
		if err != nil {
			ht.Fatalf("ParseClientID(%q) = %v", u, err)
		}
		if parsed.String() != u.String() {
			ht.Fatalf("parsed %q back to %q", u, parsed)
		}

		twist := hegel.Draw(ht, hegel.SampledFrom(names))
		twists[twist](ht, &u)
		if _, err := ParseClientID(u.String()); !errors.Is(err, ErrInvalidClientID) {
			ht.Fatalf("%s: ParseClientID(%q) = %v, want %v", twist, u, err, ErrInvalidClientID)
		}
	})
}

func TestParseDocumentAcceptsOnlyUntwistedDocuments(t *testing.T) {
	redirects := hegel.OneOf(
		hegel.Map(clientURLs(), clientURL.String),
		hegel.FromRegex(`http://(localhost|127\.0\.0\.1|\[::1\])(:[1-9][0-9]{0,3})?/[a-z]{0,8}`, true),
		hegel.FromRegex(`com\.example\.[a-z]{1,8}:/[a-z]{1,8}`, true),
	)
	badRedirects := hegel.OneOf(
		hegel.Map(redirects, func(s string) string { return s + "#" }),
		hegel.Map(clientURLs(), func(u clientURL) string { u.scheme = "http"; return u.String() }),
		hegel.Map(clientURLs(), func(u clientURL) string { return u.path }),
		hegel.Map(clientURLs(), func(u clientURL) string { u.host = ""; return u.String() }),
		hegel.Composite(func(tc hegel.TestCase) string {
			u := hegel.Draw(tc, clientURLs())
			u.host = hegel.Draw(tc, nonASCIIHosts(u.host))
			return u.String()
		}),
		hegel.FromRegex(`(?i:javascript|data|vbscript|file|blob|about):[a-z0-9/,.()]{0,12}`, true),
	)
	secrets := hegel.SampledFrom([]any{"s3cret", "", 0, false, nil, []string{}, map[string]string{}})
	authMethods := hegel.SampledFrom([]string{"client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt", "None"})
	twists := map[string]func(*hegel.T, map[string]any){
		"client_id": func(ht *hegel.T, doc map[string]any) {
			doc["client_id"] = doc["client_id"].(string) + hegel.Draw(ht, hegel.FromRegex(`[ -~]{1,5}`, true))
		},
		"client_secret": func(ht *hegel.T, doc map[string]any) {
			doc["client_secret"] = hegel.Draw(ht, secrets)
		},
		"client_secret_expires_at": func(ht *hegel.T, doc map[string]any) {
			doc["client_secret_expires_at"] = hegel.Draw(ht, secrets)
		},
		"token_endpoint_auth_method": func(ht *hegel.T, doc map[string]any) {
			delete(doc, "token_endpoint_auth_methods_supported")
			doc["token_endpoint_auth_method"] = hegel.Draw(ht, authMethods)
		},
		"token_endpoint_auth_methods_supported": func(ht *hegel.T, doc map[string]any) {
			// A nil slice would marshal as null, which reads as an absent list.
			doc["token_endpoint_auth_methods_supported"] = append([]string{}, hegel.Draw(ht, hegel.Lists(authMethods).MaxSize(3))...)
		},
		"no redirect_uris": func(_ *hegel.T, doc map[string]any) { doc["redirect_uris"] = []string{} },
		"bad redirect_uri": func(ht *hegel.T, doc map[string]any) {
			good := doc["redirect_uris"].([]string)
			at := hegel.Draw(ht, hegel.Integers(0, len(good)))
			doc["redirect_uris"] = slices.Insert(slices.Clone(good), at, hegel.Draw(ht, badRedirects))
		},
	}
	names := slices.Sorted(maps.Keys(twists))

	hegel.Test(t, func(ht *hegel.T) {
		clientID := hegel.Draw(ht, clientURLs()).String()
		want := &Document{
			ClientID:                clientID,
			ClientName:              hegel.Draw(ht, clientNames()),
			RedirectURIs:            hegel.Draw(ht, hegel.Lists(redirects).MinSize(1).MaxSize(4)),
			TokenEndpointAuthMethod: hegel.Draw(ht, hegel.SampledFrom([]string{"", "none"})),
		}
		doc := map[string]any{
			"client_id":                  want.ClientID,
			"client_name":                want.ClientName,
			"redirect_uris":              want.RedirectURIs,
			"token_endpoint_auth_method": want.TokenEndpointAuthMethod,
		}
		if hegel.Draw(ht, hegel.Booleans()) {
			methods := hegel.Draw(ht, hegel.Lists(authMethods).MaxSize(3))
			at := hegel.Draw(ht, hegel.Integers(0, len(methods)))
			doc["token_endpoint_auth_methods_supported"] = slices.Insert(slices.Clone(methods), at, "none")
			want.TokenEndpointAuthMethod = hegel.Draw(ht, authMethods)
			doc["token_endpoint_auth_method"] = want.TokenEndpointAuthMethod
		}
		got, err := parseDocument(clientID, marshal(ht, doc))
		if err != nil {
			ht.Fatalf("parseDocument(%v) = %v", doc, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			ht.Fatalf("document mismatch (-want +got):\n%s", diff)
		}

		twist := hegel.Draw(ht, hegel.SampledFrom(names))
		twists[twist](ht, doc)
		if got, err := parseDocument(clientID, marshal(ht, doc)); got != nil || !errors.Is(err, ErrInvalidDocument) {
			ht.Fatalf("%s: parseDocument(%v) = %+v, %v, want %v", twist, doc, got, err, ErrInvalidDocument)
		}
	})
}

func TestDisplayNameIsBoundedCleanAndIdempotent(t *testing.T) {
	hostile := hegel.SampledFrom([]string{"\u202E", "\u202D", "\u2066", "\u2069", "\u200F", "\u061C", "\n", "\r", "\x00", "\x1b", "\x7f", "\u0085"})

	hegel.Test(t, func(ht *hegel.T) {
		name := hegel.Draw(ht, clientNames())
		if got := displayName(name); got != name {
			ht.Fatalf("displayName(%q) = %q", name, got)
		}

		at := hegel.Draw(ht, hegel.Integers(0, len([]rune(name))))
		twist := hegel.Draw(ht, hostile)
		twisted := string([]rune(name)[:at]) + twist + string([]rune(name)[at:])
		if got := displayName(twisted); got != name {
			ht.Fatalf("displayName(%q) = %q, want %q", twisted, got, name)
		}

		arbitrary := hegel.Draw(ht, hegel.Text().MaxSize(300))
		got := displayName(arbitrary)
		if n := len([]rune(got)); n > maxClientNameRunes {
			ht.Fatalf("displayName(%q) is %d runes", arbitrary, n)
		}
		if strings.ContainsFunc(got, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }) {
			ht.Fatalf("displayName(%q) = %q keeps a control character", arbitrary, got)
		}
		if again := displayName(got); again != got {
			ht.Fatalf("displayName(%q) = %q, then %q", arbitrary, got, again)
		}
	})
}

func marshal(ht *hegel.T, doc map[string]any) []byte {
	body, err := json.Marshal(doc)
	if err != nil {
		ht.Fatalf("Marshal: %v", err)
	}
	return body
}
