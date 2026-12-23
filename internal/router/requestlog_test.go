package router

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// loggedLine is one line of the router's own log, decoded.
type loggedLine struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Method string `json:"method"`
	Path   string `json:"path"`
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
