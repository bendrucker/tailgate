package main

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/bendrucker/tailgate/internal/config"
)

// logRequests records what each request carries before anything routes it,
// so the log shows what a client sends, whichever client it is. Debug records
// the header names. Trace records their values too, except that credentials
// are replaced by a fingerprint (see redactHeaders), so trace can show which
// token a request used without writing the token down.
//
// The record names the path and never the query, which on /authorize carries
// the state and PKCE challenge. Go moves Host out of the header map, so the
// record carries it on its own.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		switch {
		case logger.Enabled(ctx, config.LevelTrace):
			logger.Log(ctx, config.LevelTrace, "request", "method", r.Method, "host", r.Host, "path", r.URL.Path, "headers", redactHeaders(r.Header))
		case logger.Enabled(ctx, slog.LevelDebug):
			logger.Debug("request", "method", r.Method, "host", r.Host, "path", r.URL.Path, "headers", headerNames(r.Header))
		}
		next.ServeHTTP(w, r)
	})
}

// headerNames lists the header's names in their canonical form, sorted, so
// two requests from the same client log the same list.
func headerNames(header http.Header) []string {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// credentialHeaders carry a secret in their value. The others are copied as
// sent, so a client that puts a secret in a header of its own shows it at
// trace.
var credentialHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization"}

// redactHeaders copies the header with each credential value replaced by its
// fingerprint. An authorization value keeps its scheme ("Bearer sha256:…")
// and a cookie keeps its name ("session=sha256:…"), because the scheme and
// the names say what kind of credential the client sent.
func redactHeaders(header http.Header) http.Header {
	redacted := header.Clone()
	for _, name := range credentialHeaders {
		values, ok := redacted[name]
		if !ok {
			continue
		}
		for i, value := range values {
			if name == "Cookie" {
				values[i] = redactCookies(value)
			} else {
				values[i] = redactAuthorization(value)
			}
		}
	}
	return redacted
}

func redactAuthorization(value string) string {
	if scheme, credentials, ok := strings.Cut(value, " "); ok {
		return scheme + " " + fingerprint(credentials)
	}
	return fingerprint(value)
}

func redactCookies(value string) string {
	cookies := strings.Split(value, ";")
	for i, cookie := range cookies {
		name, val, ok := strings.Cut(strings.TrimSpace(cookie), "=")
		if ok {
			cookies[i] = name + "=" + fingerprint(val)
		} else {
			cookies[i] = fingerprint(name)
		}
	}
	return strings.Join(cookies, "; ")
}

// fingerprint names a secret by the first 12 hex digits of its SHA-256: enough
// to tell two tokens apart in a log, and nothing a reader can use.
func fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}
