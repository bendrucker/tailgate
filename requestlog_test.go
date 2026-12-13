package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/config"
)

// logRecords runs one request through logRequests with the logger at level
// and returns the records it wrote.
func logRecords(t *testing.T, level slog.Level) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level, ReplaceAttr: levelNames}))

	served := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })
	req := httptest.NewRequest(http.MethodPost, "https://tailgate.example.ts.net/token?code=secret", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "session=secret-cookie; theme")
	req.Header.Set("User-Agent", "Claude-User")
	logRequests(logger, next).ServeHTTP(httptest.NewRecorder(), req)
	if !served {
		t.Fatal("the request never reached the next handler")
	}

	var records []map[string]any
	dec := json.NewDecoder(&buf)
	for dec.More() {
		var record map[string]any
		if err := dec.Decode(&record); err != nil {
			t.Fatalf("decode record: %v", err)
		}
		records = append(records, record)
	}
	return records
}

func TestLogRequestsAtInfoWritesNothing(t *testing.T) {
	if records := logRecords(t, slog.LevelInfo); len(records) != 0 {
		t.Errorf("records = %v, want none", records)
	}
}

func TestLogRequestsAtDebugNamesHeaders(t *testing.T) {
	records := logRecords(t, slog.LevelDebug)
	if len(records) != 1 {
		t.Fatalf("records = %v, want one", records)
	}
	got := records[0]
	want := map[string]any{
		"level":   "DEBUG",
		"msg":     "request",
		"method":  "POST",
		"host":    "tailgate.example.ts.net",
		"path":    "/token",
		"headers": []any{"Authorization", "Cookie", "User-Agent"},
	}
	delete(got, "time")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("record mismatch (-want +got):\n%s", diff)
	}
}

func TestLogRequestsAtTraceRecordsValuesAndFingerprintsCredentials(t *testing.T) {
	records := logRecords(t, config.LevelTrace)
	if len(records) != 1 {
		t.Fatalf("records = %v, want one", records)
	}
	got := records[0]
	want := map[string]any{
		"level":  "TRACE",
		"msg":    "request",
		"method": "POST",
		"host":   "tailgate.example.ts.net",
		"path":   "/token",
		"headers": map[string]any{
			"Authorization": []any{"Bearer " + fingerprint("secret-token")},
			"Cookie":        []any{"session=" + fingerprint("secret-cookie") + "; " + fingerprint("theme")},
			"User-Agent":    []any{"Claude-User"},
		},
	}
	delete(got, "time")
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("record mismatch (-want +got):\n%s", diff)
	}
}

func TestRedactHeadersLeavesTheRequestAlone(t *testing.T) {
	header := http.Header{"Authorization": {"Bearer secret-token"}}
	redactHeaders(header)
	if got := header.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want the request's own value", got)
	}
}

func TestFingerprint(t *testing.T) {
	got := fingerprint("secret-token")
	if !strings.HasPrefix(got, "sha256:") || len(got) != len("sha256:")+12 {
		t.Errorf("fingerprint = %q, want sha256: and 12 hex digits", got)
	}
	if strings.Contains(got, "secret") {
		t.Errorf("fingerprint = %q carries the secret", got)
	}
	if got == fingerprint("other-token") {
		t.Error("two tokens share a fingerprint")
	}
}
