package authserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"tailscale.com/tailcfg"
)

func TestPasskeyFailureReport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  string
		request func(page string) string
		tailnet bool
		other   bool
		status  int
		logged  bool
	}{
		{name: "logged for the person the page was shown to", method: http.MethodPost, tailnet: true, status: http.StatusNoContent, logged: true},
		{name: "refused for an unknown request", method: http.MethodPost, request: func(string) string { return "unknown" }, tailnet: true, status: http.StatusNotFound},
		{name: "refused off the tailnet", method: http.MethodPost, status: http.StatusForbidden},
		{name: "refused for another person", method: http.MethodPost, tailnet: true, other: true, status: http.StatusForbidden},
		{name: "refused as a get", method: http.MethodGet, tailnet: true, status: http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var logs bytes.Buffer
			f.server.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			page := f.consent(t, f.authorizeQuery())
			request := page
			if tc.request != nil {
				request = tc.request(page)
			}
			if tc.other {
				other := person()
				other.UserProfile = &tailcfg.UserProfile{ID: 67890, LoginName: "else@example.com"}
				f.identify.who = other
			}
			logs.Reset()

			form := url.Values{"request": {request}, "name": {"NotAllowedError"}, "message": {"The operation\neither timed out or was not allowed." + strings.Repeat("x", 2*maxReportField)}}
			req := httptest.NewRequest(tc.method, PasskeyFailurePath, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Safari")
			if tc.tailnet {
				req = onTailnet(req)
			}
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}

			var record map[string]any
			for line := range strings.Lines(logs.String()) {
				var r map[string]any
				if err := json.Unmarshal([]byte(line), &r); err == nil && r["msg"] == "passkey ceremony failed in the browser" {
					record = r
				}
			}
			if (record != nil) != tc.logged {
				t.Fatalf("failure logged = %v, want %v:\n%s", record != nil, tc.logged, logs.String())
			}
			if !tc.logged {
				return
			}
			want := map[string]any{"upstream": testUpstream, "sub": "12345", "enroll": true, "error": "NotAllowedError", "user_agent": "Safari"}
			for key, value := range want {
				if record[key] != value {
					t.Errorf("%s = %v, want %v", key, record[key], value)
				}
			}
			message, _ := record["message"].(string)
			if len(message) > maxReportField || strings.Contains(message, "\n") || !strings.HasPrefix(message, "The operationeither") {
				t.Errorf("message = %q, want one line of at most %d bytes", message, maxReportField)
			}

			// The report leaves the consent page answerable, so the person
			// can approve again from it.
			f.approve(t, page)
		})
	}
}
