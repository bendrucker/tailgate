package authserver

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/cimd"
)

//go:embed consent.html
var pagesHTML string

// consentScript runs the passkey ceremony on the consent page and reports a
// ceremony that fails to PasskeyFailurePath. It is the only script tailgate
// serves, and the consent page's policy allows it by digest, so no other
// script runs there.
//
//go:embed consent.js
var consentScript string

var consentScriptPolicy = scriptPolicy(consentScript)

// enrollScript runs the registration ceremony on the enroll page, which allows it
// by digest the same way.
//
//go:embed enroll.js
var enrollScript string

var enrollScriptPolicy = scriptPolicy(enrollScript)

// signInScript runs the passkey sign-in under the passkey profile.
//
//go:embed signin.js
var signInScript string

var signInScriptPolicy = scriptPolicy(signInScript)

func scriptPolicy(script string) string {
	sum := sha256.Sum256([]byte(script))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

const basePolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"

// pages holds the consent, grants and error pages. All are rendered with
// html/template, so every value the request supplied is escaped.
var pages = template.Must(template.New("pages").Funcs(template.FuncMap{"initial": initial, "maxName": func() int { return auth.MaxGrantNameLength }}).Parse(pagesHTML))

// initial is the first character of s, for the client's monogram. Slicing
// the string by byte would cut a multibyte character in half.
func initial(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError {
		return ""
	}
	return s[:size]
}

// consentPage is what the person sees before deciding. The client is shown by
// the name its document claims and by the host that published the document,
// since the name is the client's own assertion and the host is what the
// draft has the server display.
type consentPage struct {
	Request    string
	ClientName string
	ClientHost string
	ClientURI  string
	Redirect   redirectTarget
	Upstream   string
	Resource   string
	Person     string
	PersonName string
	// Ceremony is the passkey options as JSON, and Enroll whether they create
	// the person's first passkey.
	Ceremony string
	Enroll   bool
	// Existing are the person's live grants for this client and upstream,
	// one of which the approval may replace.
	Existing []existingGrant
	Script   template.JS
}

// redirectTarget is where approving sends the code, as the consent page shows
// it. The page always names Host or App outside the folded details, since the
// spec has the redirect's host clearly displayed.
type redirectTarget struct {
	URI string
	// Host is the host the code goes to, or empty for an app's own scheme.
	Host string
	// App is the scheme of a redirect that opens an app, or empty.
	App string
	// Loopback is a redirect to a program on the browser's own machine. Any
	// program there can listen on the port, so the client's document proves
	// nothing about which one gets the code.
	Loopback bool
}

func redirectTargetOf(u *url.URL) redirectTarget {
	target := redirectTarget{URI: u.String()}
	if u.Scheme != "https" && u.Scheme != "http" {
		target.App = u.Scheme
		return target
	}
	target.Host = u.Host
	target.Loopback = cimd.IsLoopbackHost(u.Hostname())
	return target
}

// enrollPage is the page an enrollment link opens.
type enrollPage struct {
	Person     string
	PersonName string
	Script     template.JS
}

// existingGrant is a grant the consent page offers to replace. Every account
// of a hosted client looks the same to tailgate. The person tells them apart
// by the name they gave each, and by when each was approved and refreshed.
type existingGrant struct {
	ID        string
	Name      string
	Approved  stamp
	Refreshed stamp
}

func existingRows(grants []auth.GrantInfo, now time.Time) []existingGrant {
	rows := make([]existingGrant, 0, len(grants))
	for _, g := range grants {
		rows = append(rows, existingGrant{ID: g.ID, Name: g.Name, Approved: stampOf(g.Approved, now), Refreshed: stampOf(g.Refreshed, now)})
	}
	return rows
}

// errorPage says what went wrong in Detail. Technical, when set, is the
// underlying error, shown folded away for whoever is debugging. Return, when
// set, is a link that reports the error to the client named in ReturnTo.
type errorPage struct {
	Title     string
	Detail    string
	Technical string
	Return    template.URL
	ReturnTo  string
}

func (s *Server) renderConsent(w http.ResponseWriter, page consentPage) {
	page.Script = template.JS(consentScript) //nolint:gosec // The embedded script is a build-time constant, pinned by its CSP hash.
	s.renderPage(w, http.StatusOK, "consent", page, "script-src "+consentScriptPolicy+"; connect-src 'self'")
}

func (s *Server) renderEnroll(w http.ResponseWriter, page enrollPage) {
	page.Script = template.JS(enrollScript) //nolint:gosec // The embedded script is a build-time constant, pinned by its CSP hash.
	s.renderPage(w, http.StatusOK, "enroll", page, "script-src "+enrollScriptPolicy+"; connect-src 'self'")
}

func (s *Server) renderError(w http.ResponseWriter, status int, title, detail string) {
	s.renderPage(w, status, "error", errorPage{Title: title, Detail: detail}, "")
}

// renderFailure is renderError for a failure with an underlying error,
// which the page keeps out of the detail sentence.
func (s *Server) renderFailure(w http.ResponseWriter, status int, title, detail string, err error) {
	s.renderPage(w, status, "error", errorPage{Title: title, Detail: detail, Technical: err.Error()}, "")
}

// renderClientError answers a request that failed after its redirect URI was
// validated and before any consent page was shown. The client is told only if
// the person follows the link, so a request built to fail takes nobody to the
// redirect URI unasked.
func (s *Server) renderClientError(w http.ResponseWriter, status int, redirectURI, state, code, description, detail string) {
	page := errorPage{Title: "Authorization request refused", Detail: detail, Technical: code + ": " + description}
	if link, name, ok := s.errorLink(redirectURI, state, code, description); ok {
		page.Return, page.ReturnTo = link, name
	}
	s.renderPage(w, status, "error", page, "")
}

// renderNotOnTailnet answers a request over Funnel under the tailnet profile,
// whose connection doesn't carry a tailnet peer to resolve.
func (s *Server) renderNotOnTailnet(w http.ResponseWriter) {
	s.logger.Warn("refusing a page to a connection from outside the tailnet")
	s.renderError(w, http.StatusForbidden, "Open this page from your tailnet", "This page needs to know who you are, and only a connection from a device on the tailnet tells tailgate that. Open the same URL from a device signed in to the tailnet.")
}

// renderPage writes a page under a policy that allows no script, unless
// scripts adds the directives this page's script needs.
func (s *Server) renderPage(w http.ResponseWriter, status int, name string, data any, scripts string) {
	var body bytes.Buffer
	if err := pages.ExecuteTemplate(&body, name, data); err != nil {
		s.logger.Error("rendering page", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	noStore(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(body.Len()))
	h.Set("X-Content-Type-Options", "nosniff")
	policy := basePolicy
	if scripts != "" {
		policy += "; " + scripts
	}
	h.Set("Content-Security-Policy", policy)
	// same-origin rather than no-referrer, which this page cannot use. Under
	// no-referrer a browser serializes the Origin of a non-GET navigation as
	// the opaque "null" rather than omitting it, so the consent form's own
	// POST back to /authorize arrives at an origin check that refuses null and
	// no one can ever approve a client. same-origin leaves the real Origin on
	// that POST and still sends no referrer to the client's redirect_uri,
	// which is what keeps the authorization request's parameters off the wire.
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	w.Write(body.Bytes())
}
