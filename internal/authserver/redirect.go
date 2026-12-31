package authserver

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/bendrucker/tailgate/internal/cimd"
)

// resolveRedirectURI picks the redirect URI an authorization request will
// return to. A requested URI must match one the client's document registers
// exactly, per RFC 9700 section 4.1.3, with the RFC 8252 section 7.3 exception
// that a loopback URI may vary its port. A request that names none is served
// only when the document registers exactly one, per RFC 6749 section 3.1.2.3.
func resolveRedirectURI(requested string, registered []string) (string, bool) {
	if requested == "" {
		if len(registered) == 1 {
			return registered[0], true
		}
		return "", false
	}
	for _, candidate := range registered {
		if candidate == requested || loopbackMatch(candidate, requested) {
			return requested, true
		}
	}
	return "", false
}

// loopbackMatch reports whether two http loopback URIs differ only by port.
// Everything else is compared as written rather than as parsed, since the
// port is the one thing RFC 8252 lets vary: the scheme in lower case, the
// path with its escapes, and a query that is present even when empty.
// Userinfo and a fragment are no part of a redirect URI, so neither side may
// carry one.
func loopbackMatch(registered, requested string) bool {
	if !strings.HasPrefix(registered, "http://") || !strings.HasPrefix(requested, "http://") || strings.Contains(registered+requested, "#") {
		return false
	}
	a, err := url.Parse(registered)
	if err != nil {
		return false
	}
	b, err := url.Parse(requested)
	if err != nil {
		return false
	}
	if a.User != nil || b.User != nil || !cimd.IsLoopbackHost(a.Hostname()) || a.Hostname() != b.Hostname() {
		return false
	}
	return a.EscapedPath() == b.EscapedPath() && a.ForceQuery == b.ForceQuery && a.RawQuery == b.RawQuery
}

// redirectWith sends the browser back to redirectURI with params and the
// issuer added to its query, keeping any query the client registered. GET
// answers 302 and a form POST answers 303, so the browser makes a GET either
// way.
func (s *Server) redirectWith(w http.ResponseWriter, r *http.Request, redirectURI string, params url.Values) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	s.addResponse(target, params)

	noStore(w.Header())
	status := http.StatusFound
	if r.Method == http.MethodPost {
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, target.String(), status)
}

// addResponse adds an authorization response to target's query. Every response
// names its issuer, errors included, as RFC 9207 section 2 requires of a server
// whose metadata says so. A client talking to several authorization servers
// compares it with the one it sent the person to, so a code from tailgate never
// goes to another server's token endpoint.
func (s *Server) addResponse(target *url.URL, params url.Values) {
	query := target.Query()
	query.Set("iss", s.origin)
	for key, values := range params {
		for _, value := range values {
			query.Set(key, value)
		}
	}
	target.RawQuery = query.Encode()
}

// redirectError reports an authorization failure to the client through its
// redirect URI, as RFC 6749 section 4.1.2.1 has it once the redirect URI is
// validated. It is for a failure after a person answered a consent page;
// before that, errorLink is what keeps the report from being automatic.
func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	s.redirectWith(w, r, redirectURI, errorParams(state, code, description))
}

func errorParams(state, code, description string) url.Values {
	params := url.Values{"error": {code}}
	if description != "" {
		params.Set("error_description", description)
	}
	if state != "" {
		params.Set("state", state)
	}
	return params
}

// errorLink is where redirectError would send the browser, as a link for a
// page to offer and the name to show for it. It reports false for a URI a
// link must never carry: one that does not parse, or one whose scheme runs
// script or opens local content when followed. html/template would rewrite a
// custom app scheme it does not know, so the link is marked safe here, and
// this check is what makes that true.
func (s *Server) errorLink(redirectURI, state, code, description string) (template.URL, string, bool) {
	target, err := url.Parse(redirectURI)
	if err != nil || target.Scheme == "" || cimd.UnsafeRedirectScheme(target.Scheme) {
		return "", "", false
	}
	s.addResponse(target, errorParams(state, code, description))
	name := target.Host
	if name == "" {
		name = "the client"
	}
	//nolint:gosec // The scheme is checked above and the template escapes the rest for its attribute.
	return template.URL(target.String()), name, true
}
