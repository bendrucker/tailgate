package adminui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
)

const consoleOrigin = "https://tailgate.example.ts.net:8080"

type fakeRegistrar struct {
	beginErr   error
	registered []string
}

func (f *fakeRegistrar) BeginStepUp(auth.Identity) (authserver.StepUp, error) {
	return authserver.StepUp{Options: json.RawMessage(`{"challenge":"AA"}`)}, f.beginErr
}

func (f *fakeRegistrar) BeginRegistration(_ authserver.StepUp, origin, posted string, user auth.Identity, replace bool) (authserver.Registration, error) {
	if origin != consoleOrigin || posted != "signed" {
		return authserver.Registration{}, errors.New("signature does not verify")
	}
	return authserver.Registration{Options: json.RawMessage(`{"challenge":"BB","user":{"id":"` + user.Subject + map[bool]string{true: "-replace"}[replace] + `"}}`)}, nil
}

func (f *fakeRegistrar) FinishRegistration(reg authserver.Registration, origin, posted string) error {
	if origin != consoleOrigin || posted != "created" {
		return errors.New("attestation does not verify")
	}
	var options struct {
		User struct{ ID string } `json:"user"`
	}
	_ = json.Unmarshal(reg.Options, &options)
	f.registered = append(f.registered, options.User.ID)
	return nil
}

type registerClient struct {
	t       *testing.T
	handler http.Handler
}

func (c registerClient) post(path, origin string, form url.Values) (int, map[string]any) {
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

func TestRegister(t *testing.T) {
	you := auth.Identity{Subject: "42", Email: "you@example.com"}
	other := auth.Identity{Subject: "7", Email: "other@example.com"}
	for _, tc := range []struct {
		name     string
		user     string
		beginErr error
		origin   string
		// createAs is the identity posting the second step, and signed the
		// credential it posts.
		createAs auth.Identity
		signed   string
		created  string
		// swap answers each step with the other step's request.
		swap       bool
		statuses   []int
		registered []string
	}{
		{name: "an admin registers a user's passkey", user: "88", origin: consoleOrigin, createAs: you, signed: "signed", created: "created", statuses: []int{200, 200, 204}, registered: []string{"88-replace"}},
		{name: "an admin with no passkey", user: "88", beginErr: authserver.ErrNoPasskey, origin: consoleOrigin, statuses: []int{403}},
		{name: "a request from another site", user: "88", origin: "https://evil.example", statuses: []int{403}},
		{name: "a request with no origin", user: "88", statuses: []int{403}},
		{name: "an unknown user", user: "999", origin: consoleOrigin, statuses: []int{404}},
		{name: "a user with no login", user: "77", origin: consoleOrigin, statuses: []int{404}},
		{name: "a step-up finished by another admin", user: "88", origin: consoleOrigin, createAs: other, signed: "signed", statuses: []int{200, 404}},
		{name: "an admin signature that does not verify", user: "88", origin: consoleOrigin, createAs: you, signed: "forged", statuses: []int{200, 403}},
		{name: "a passkey that does not verify", user: "88", origin: consoleOrigin, createAs: you, signed: "signed", created: "forged", statuses: []int{200, 200, 400}},
		{name: "steps answered out of order", user: "88", origin: consoleOrigin, createAs: you, signed: "signed", swap: true, statuses: []int{200, 200, 404}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registrar := &fakeRegistrar{beginErr: tc.beginErr}
			current := you
			opts := newOptions(you, nil)
			opts.Identify = func(context.Context, netip.AddrPort) (auth.Identity, error) { return current, nil }
			opts.Admits = func(string) bool { return true }
			opts.Users = func(context.Context) []User {
				return []User{{Subject: "88", Login: "new@example.com"}, {Subject: "77", Passkeys: 1}}
			}
			opts.Register = registrar
			client := registerClient{t: t, handler: Handler(opts)}
			base := "/users/" + tc.user + "/passkeys"

			var statuses []int
			code, body := client.post(base+"/sign-in", tc.origin, url.Values{})
			statuses = append(statuses, code)
			if code == http.StatusOK {
				current = tc.createAs
				first := body["request"].(string)
				code, body = client.post(base+"/create", consoleOrigin, url.Values{"request": {first}, "credential": {tc.signed}, "replace": {"on"}})
				statuses = append(statuses, code)
				if code == http.StatusOK {
					request := body["request"].(string)
					if tc.swap {
						request = first
					}
					code, _ = client.post(base, consoleOrigin, url.Values{"request": {request}, "credential": {tc.created}})
					statuses = append(statuses, code)
				}
			}
			if !slices.Equal(statuses, tc.statuses) {
				t.Errorf("statuses = %v, want %v (last body %v)", statuses, tc.statuses, body)
			}
			if !slices.Equal(registrar.registered, tc.registered) {
				t.Errorf("registered %v, want %v", registrar.registered, tc.registered)
			}
		})
	}
}

func TestRegisterForm(t *testing.T) {
	for _, tc := range []struct {
		name      string
		registrar Registrar
		want      bool
	}{
		{name: "with a registrar", registrar: &fakeRegistrar{}, want: true},
		{name: "without one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := newOptions(auth.Identity{Subject: "42", Email: "you@example.com"}, nil)
			opts.Register = tc.registrar
			req := httptest.NewRequest(http.MethodGet, "/users/42", nil)
			req.RemoteAddr = "100.64.0.1:1234"
			rec := httptest.NewRecorder()
			Handler(opts).ServeHTTP(rec, req)
			if got := strings.Contains(rec.Body.String(), `<script src="/static/register.js">`); got != tc.want {
				t.Errorf("page offers registration = %v, want %v", got, tc.want)
			}
		})
	}
}
