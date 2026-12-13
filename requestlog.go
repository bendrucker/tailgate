package main

import (
	"log/slog"
	"net/http"
	"slices"

	"github.com/bendrucker/tailgate/internal/config"
)

// logRequests records what each request carries before anything routes it,
// so the log shows what a client sends, whichever client it is. Debug records
// the header names. Trace records their values instead, and those include
// bearer tokens and cookies, so trace is for a short, deliberate look.
//
// The record names the path and never the query, which on /authorize carries
// the state and PKCE challenge. Go moves Host out of the header map, so the
// record carries it on its own.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		switch {
		case logger.Enabled(ctx, config.LevelTrace):
			logger.Log(ctx, config.LevelTrace, "request", "method", r.Method, "host", r.Host, "path", r.URL.Path, "headers", r.Header)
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
