package proxy

import (
	"net/http"
	"strings"
)

// IdentityHeaderPrefix is reserved for headers tailgate sets about the caller.
// Inbound headers matching it are stripped, so a client can never present one
// and have an upstream mistake it for tailgate's assertion.
const IdentityHeaderPrefix = "X-Tailgate-"

// strippedHeaders are the exact names an upstream could mistake for an
// assertion about the caller, spelled the way foldHeaderName leaves them.
//
// Cookie is here because every upstream, the authorization server facade, the
// metadata documents, and the site share one Funnel origin, so a browser sends
// one origin's cookie to whichever upstream the path names. The addresses and
// user names are what other authenticating proxies state about a caller: an
// upstream written to sit behind one of those reads the header as that
// proxy's word, and tailgate is the proxy it sits behind now.
var strippedHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"forwarded":           true,
	"x-forwarded":         true,
	"x-real-ip":           true,
	"x-client-ip":         true,
	"x-cluster-client-ip": true,
	"true-client-ip":      true,
	"cf-connecting-ip":    true,
	"x-original-url":      true,
	"x-rewrite-url":       true,
	"remote-user":         true,
	"x-remote-user":       true,
	"x-remote-email":      true,
	"x-remote-groups":     true,
}

// strippedPrefixes are the families of such names, folded the same way. Each
// belongs to tailgate itself or to another proxy that asserts identity:
// Tailscale Serve, oauth2-proxy, Grafana's auth proxy, Google's Identity-Aware
// Proxy, an AWS load balancer, and Azure App Service.
var strippedPrefixes = []string{
	foldHeaderName(IdentityHeaderPrefix),
	"x-forwarded-",
	"tailscale-",
	"x-auth-request-",
	"x-authenticated-",
	"x-webauth-",
	"x-goog-authenticated-user-",
	"x-amzn-oidc-",
	"x-ms-client-principal",
}

// StripRequest removes everything an upstream could mistake for an assertion
// about the caller: the client's bearer token, proxy credentials, and the
// forwarding and identity headers only tailgate may state.
//
// Trailers are cleared alongside the headers because they are a second header
// map on the same request. Go's server accepts a trailer announcing any name,
// r.Clone copies the map, and http.Transport re-emits it after the body, so a
// name refused in the header arrives at the upstream regardless. That defeats
// every decision tailgate makes from a header, since tailgate reads the map it
// validated while the upstream reads both.
//
// It lives on the seam because the no-token-passthrough invariant must not
// depend on caller discipline: the router strips before dispatch, and each
// transport strips again on the way out.
func StripRequest(r *http.Request) {
	StripCredentials(r.Header)
	r.Trailer = nil
	for name := range r.Header {
		if foldHeaderName(name) == "trailer" {
			delete(r.Header, name)
		}
	}
}

// StripCredentials strips one header map. Callers holding a whole request want
// StripRequest, which also clears the trailers.
//
// The names are a denylist. A header outside it reaches the upstream as the
// caller sent it, so an upstream must take nothing about the caller from a
// header tailgate did not write.
func StripCredentials(header http.Header) {
	for name := range header {
		if assertsIdentity(name) {
			delete(header, name)
		}
	}
}

// assertsIdentity reports whether a header name is one the strip removes.
func assertsIdentity(name string) bool {
	folded := foldHeaderName(name)
	if strippedHeaders[folded] {
		return true
	}
	for _, prefix := range strippedPrefixes {
		if strings.HasPrefix(folded, prefix) {
			return true
		}
	}
	return false
}

// foldHeaderName lowercases a name and reads an underscore as a hyphen, so
// every spelling an upstream could fold together compares equal here.
// Underscore is a valid token byte that canonicalization leaves alone, so
// X_Real_IP is a distinct map key from X-Real-Ip, and a CGI-style upstream
// folds the two back together into one variable name. Case is folded rather
// than left to the map's canonical keys because a key written to the map
// directly is not canonical.
func foldHeaderName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}
