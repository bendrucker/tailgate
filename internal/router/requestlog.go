package router

import (
	"log/slog"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/bendrucker/tailgate/internal/audit"
)

// Bounds on the request fields a log line repeats. The request line is the
// caller's to fill up to DefaultMaxHeaderBytes, and a handler that escapes it
// writes several bytes for each one received, so an unbounded field lets an
// anonymous caller spend the operator's disk faster than its own bandwidth.
const (
	// maxLoggedMethodBytes is well past the longest registered method.
	maxLoggedMethodBytes = 32
	// maxLoggedPathBytes is several times the longest path tailgate serves,
	// which leaves a probe for a path it does not serve recognizable.
	maxLoggedPathBytes = 256
)

// logRequest records a request that reaches no authorization decision.
func (rt *Router) logRequest(msg string, r *http.Request) {
	rt.logger.LogAttrs(r.Context(), slog.LevelInfo, msg, requestAttrs(r)...)
}

// requestAttrs describes a request with fields of bounded size, for any line
// that can be written before the caller has been authenticated. The client
// address is the only thing such a line has to tell one caller from another.
func requestAttrs(r *http.Request) []slog.Attr {
	return []slog.Attr{
		slog.String("method", boundLogged(r.Method, maxLoggedMethodBytes)),
		slog.String("path", boundLogged(r.URL.EscapedPath(), maxLoggedPathBytes)),
		audit.ClientAddr(r.Context()),
	}
}

// boundLogged cuts s to at most limit bytes, on a character boundary, and says
// how long it was. A value that fits is returned as it came.
func boundLogged(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := max(limit, 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[cut from " + strconv.Itoa(len(s)) + " bytes]"
}
