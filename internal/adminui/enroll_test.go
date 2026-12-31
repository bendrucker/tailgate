package adminui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
)

const consoleOrigin = "https://tailgate.example.ts.net:8080"

type fakeEnroller struct {
	beginErr  error
	finishErr error
	created   []string
}

func (f *fakeEnroller) BeginStepUp(auth.Identity) (authserver.StepUp, error) {
	return authserver.StepUp{Options: json.RawMessage(`{"challenge":"AA"}`)}, f.beginErr
}

func (f *fakeEnroller) FinishStepUp(_ authserver.StepUp, origin, posted string) error {
	if origin != consoleOrigin || posted != "signed" {
		return errors.New("signature does not verify")
	}
	return f.finishErr
}

func (f *fakeEnroller) CreateEnrollment(email string, replace bool) (string, error) {
	f.created = append(f.created, email+map[bool]string{true: " replace", false: ""}[replace])
	return "https://tailgate.example.ts.net/enroll#code", nil
}

// enrollClient posts to the console as one admin.
type enrollClient struct {
	t       *testing.T
	handler http.Handler
}

func (c enrollClient) post(path, origin string, form url.Values) (int, map[string]any) {
	c.t.Helper()
	req := httptest.NewRequest(http.MethodPost, consoleOrigin+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.RemoteAddr = "100.64.0.1:1234"
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestEnroll(t *testing.T) {
	you := auth.Identity{Subject: "42", Email: "you@example.com"}
	other := auth.Identity{Subject: "7", Email: "other@example.com"}
	for _, tc := range []struct {
		name      string
		beginErr  error
		origin    string
		finishAs  auth.Identity
		signed    string
		finishErr error
		again     bool
		begin     int
		finish    int
		created   []string
	}{
		{name: "signed by the admin who asked", origin: consoleOrigin, finishAs: you, signed: "signed", begin: 200, finish: 200, created: []string{"new@example.com replace"}},
		{name: "an admin with no passkey", beginErr: authserver.ErrNoPasskey, origin: consoleOrigin, begin: 403},
		{name: "a request from another site", origin: "https://evil.example", begin: 403},
		{name: "a request with no origin", begin: 403},
		{name: "finished by another admin", origin: consoleOrigin, finishAs: other, signed: "signed", begin: 200, finish: 404},
		{name: "a signature that does not verify", origin: consoleOrigin, finishAs: you, signed: "forged", begin: 200, finish: 403},
		{name: "a prompt answered twice", origin: consoleOrigin, finishAs: you, signed: "signed", again: true, begin: 200, finish: 404, created: []string{"new@example.com replace"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enroller := &fakeEnroller{beginErr: tc.beginErr, finishErr: tc.finishErr}
			current := you
			opts := newOptions(you, nil)
			opts.Identify = func(context.Context, netip.AddrPort) (auth.Identity, error) { return current, nil }
			opts.Admits = func(string) bool { return true }
			opts.Enroll = enroller
			client := enrollClient{t: t, handler: Handler(opts)}

			code, body := client.post("/enroll/begin", tc.origin, url.Values{"login": {"new@example.com"}, "replace": {"on"}})
			if code != tc.begin {
				t.Fatalf("begin = %d %v, want %d", code, body, tc.begin)
			}
			if code == http.StatusOK {
				current = tc.finishAs
				finish := url.Values{"request": {body["request"].(string)}, "credential": {tc.signed}}
				code, body = client.post("/enroll/finish", consoleOrigin, finish)
				if tc.again {
					code, body = client.post("/enroll/finish", consoleOrigin, finish)
				}
				if code != tc.finish {
					t.Fatalf("finish = %d %v, want %d", code, body, tc.finish)
				}
				if code == http.StatusOK && body["url"] != "https://tailgate.example.ts.net/enroll#code" {
					t.Errorf("finish url = %v", body["url"])
				}
			}
			if strings.Join(enroller.created, ",") != strings.Join(tc.created, ",") {
				t.Errorf("created %v, want %v", enroller.created, tc.created)
			}
		})
	}
}

func TestEnrollOffWithoutAnEnroller(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/enroll", nil)
	req.RemoteAddr = "100.64.0.1:1234"
	rec := httptest.NewRecorder()
	Handler(newOptions(auth.Identity{Subject: "42", Email: "you@example.com"}, nil)).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /enroll = %d, want 404", rec.Code)
	}
}

func TestEnrollPage(t *testing.T) {
	opts := newOptions(auth.Identity{Subject: "42", Email: "you@example.com"}, nil)
	opts.Enroll = &fakeEnroller{}
	req := httptest.NewRequest(http.MethodGet, "/enroll?login=you@example.com", nil)
	req.RemoteAddr = "100.64.0.1:1234"
	rec := httptest.NewRecorder()
	Handler(opts).ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{`value="you@example.com"`, `<script src="/static/enroll.js">`} {
		if !strings.Contains(body, want) {
			t.Errorf("enroll page lacks %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
}
