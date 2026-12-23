package router

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
)

// loggedLine is one line of the router's own log, decoded.
type loggedLine struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Client string `json:"client_addr"`
}

// captureLog points the harness's request log at a buffer.
func captureLog(buf *bytes.Buffer) func(*Options) {
	return func(o *Options) { o.Logger = slog.New(slog.NewJSONHandler(buf, nil)) }
}

func decodeLog(t *testing.T, buf *bytes.Buffer) []loggedLine {
	t.Helper()
	var lines []loggedLine
	for raw := range strings.Lines(buf.String()) {
		var line loggedLine
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line %q: %v", raw, err)
		}
		lines = append(lines, line)
	}
	return lines
}

// Every line here is written for a caller nobody has authenticated, and the
// request line is theirs to fill up to the header limit. A control byte
// escapes to several bytes in the path and again in the log encoding, so an
// unbounded field writes more than the request delivered.
func TestUnauthenticatedLogLinesAreBounded(t *testing.T) {
	// One line may hold both fields at their bounds, their cut markers, and
	// the handler's own framing.
	const maxLine = 1 << 10
	padding := strings.Repeat("\x01", DefaultMaxHeaderBytes-(4<<10))
	facadePath := "/authorize/" + padding
	sitePath := "/favicon/" + padding

	for _, tc := range []struct {
		name string
		path string
		msg  string
	}{
		{name: "no route", path: "/" + padding, msg: "no route"},
		{name: "discovery", path: "/.well-known/oauth-protected-resource/" + padding, msg: "discovery request"},
		{name: "authorization server", path: facadePath, msg: "authorization server request"},
		{name: "site", path: sitePath, msg: "site request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			h := newHarness(t, captureLog(&buf), func(o *Options) {
				o.AuthServer = &recordingAuthServer{paths: map[string]bool{facadePath: true}}
				o.Site = &recordingAuthServer{paths: map[string]bool{sitePath: true}}
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.URL.Path = tc.path
			req.Method = strings.Repeat("M", 4<<10)
			h.serve(req)

			if buf.Len() > maxLine {
				t.Errorf("a %d byte request line logged %d bytes, want at most %d", len(tc.path)+len(req.Method), buf.Len(), maxLine)
			}
			lines := decodeLog(t, &buf)
			if len(lines) != 1 {
				t.Fatalf("logged %d lines, want 1: %+v", len(lines), lines)
			}
			line := lines[0]
			if line.Msg != tc.msg {
				t.Errorf("msg = %q, want %q", line.Msg, tc.msg)
			}
			if want := boundLogged(req.URL.EscapedPath(), maxLoggedPathBytes); line.Path != want {
				t.Errorf("path = %q, want %q", line.Path, want)
			}
			if want := boundLogged(req.Method, maxLoggedMethodBytes); line.Method != want {
				t.Errorf("method = %q, want %q", line.Method, want)
			}
		})
	}
}

func TestUnauthenticatedLogLinesKeepAnOrdinaryRequest(t *testing.T) {
	var buf bytes.Buffer
	h := newHarness(t, captureLog(&buf))

	h.serve(httptest.NewRequest(http.MethodGet, "/mcp/nope", nil))

	want := []loggedLine{{Level: "INFO", Msg: "no route", Method: http.MethodGet, Path: "/mcp/nope"}}
	if got := decodeLog(t, &buf); len(got) != 1 || got[0] != want[0] {
		t.Errorf("log = %+v, want %+v", got, want)
	}
}

// The address is recovered per connection and is the only thing that tells
// one anonymous caller from another, so every line written for one carries it,
// and so does the decision on a token that was refused.
func TestLogLinesNameTheClientAddress(t *testing.T) {
	client := netip.MustParseAddr("203.0.113.7")
	facade := &recordingAuthServer{paths: map[string]bool{"/token": true}}
	site := &recordingAuthServer{paths: map[string]bool{"/favicon.ico": true}}

	for _, tc := range []struct {
		name  string
		req   func(h *harness) *http.Request
		msg   string
		level string
	}{
		{
			name:  "no route",
			req:   func(*harness) *http.Request { return httptest.NewRequest(http.MethodGet, "/mcp/nope", nil) },
			msg:   "no route",
			level: "INFO",
		},
		{
			name: "discovery",
			req: func(h *harness) *http.Request {
				return httptest.NewRequest(http.MethodGet, h.urls.MetadataPath(httpUpstream), nil)
			},
			msg:   "discovery request",
			level: "INFO",
		},
		{
			name:  "authorization server",
			req:   func(*harness) *http.Request { return httptest.NewRequest(http.MethodPost, "/token", nil) },
			msg:   "authorization server request",
			level: "INFO",
		},
		{
			name:  "site",
			req:   func(*harness) *http.Request { return httptest.NewRequest(http.MethodGet, "/favicon.ico", nil) },
			msg:   "site request",
			level: "INFO",
		},
		{
			name:  "refused token",
			req:   func(*harness) *http.Request { return post(PathPrefix+httpUpstream, "forged") },
			msg:   audit.Message,
			level: "WARN",
		},
		{
			name: "allowed request",
			req: func(h *harness) *http.Request {
				h.grant("good", "42", "user@example.com", httpUpstream)
				return post(PathPrefix+httpUpstream, "good")
			},
			msg:   audit.Message,
			level: "INFO",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			h := newHarness(t, captureLog(&buf), func(o *Options) {
				o.AuthServer = facade
				o.Site = site
				o.Audit = audit.New(o.Logger)
			})
			req := tc.req(h)
			h.serve(req.WithContext(auth.WithClientAddr(req.Context(), client)))

			lines := decodeLog(t, &buf)
			if len(lines) != 1 {
				t.Fatalf("logged %d lines, want 1: %+v", len(lines), lines)
			}
			if lines[0].Msg != tc.msg || lines[0].Level != tc.level {
				t.Errorf("line = %s %q, want %s %q", lines[0].Level, lines[0].Msg, tc.level, tc.msg)
			}
			if lines[0].Client != client.String() {
				t.Errorf("client_addr = %q, want %q", lines[0].Client, client)
			}
		})
	}
}

// panickingFacade claims every path and fails on all of them.
type panickingFacade struct{}

func (panickingFacade) Handles(string) bool { return true }

func (panickingFacade) ServeHTTP(http.ResponseWriter, *http.Request) { panic("facade exploded") }

// A panic is logged for whoever provoked it, which may be a caller nobody has
// authenticated, so its line repeats the request under the same bounds.
func TestPanicLogBoundsTheRequestLine(t *testing.T) {
	var buf bytes.Buffer
	h := newHarness(t, captureLog(&buf), func(o *Options) { o.AuthServer = panickingFacade{} })

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "/" + strings.Repeat("\x01", DefaultMaxHeaderBytes-(4<<10))
	req.Method = strings.Repeat("M", 4<<10)
	if resp := h.serve(req); resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusInternalServerError)
	}

	var panicked []loggedLine
	for _, line := range decodeLog(t, &buf) {
		if line.Msg == "panic serving request" {
			panicked = append(panicked, line)
		}
	}
	if len(panicked) != 1 {
		t.Fatalf("logged %d panic lines, want 1", len(panicked))
	}
	if want := boundLogged(req.URL.EscapedPath(), maxLoggedPathBytes); panicked[0].Path != want {
		t.Errorf("path = %q, want %q", panicked[0].Path, want)
	}
	if want := boundLogged(req.Method, maxLoggedMethodBytes); panicked[0].Method != want {
		t.Errorf("method = %q, want %q", panicked[0].Method, want)
	}
}
