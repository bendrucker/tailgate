package authserver

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
)

// stepUpCeremony reads a step-up's options the way the admin page's script
// would.
func stepUpCeremony(t *testing.T, step StepUp) pageCeremony {
	t.Helper()
	var c pageCeremony
	if err := json.Unmarshal(step.Options, &c.PublicKey); err != nil {
		t.Fatalf("decode step-up options: %v", err)
	}
	return c
}

func TestStepUp(t *testing.T) {
	for _, tc := range []struct {
		name string
		// signAt is the origin the authenticator reports, and verifyAt the one
		// the admin page names.
		signAt, verifyAt string
		replay           bool
		want             string
	}{
		{name: "signed at the admin page", signAt: ":8080", verifyAt: ":8080"},
		{name: "signed at another origin", signAt: ":9090", verifyAt: ":8080", want: "is not tailgate's"},
		{name: "an admin page on another host", signAt: "https://evil.example", verifyAt: "https://evil.example", want: "not on tailgate's host"},
		{name: "an answer used twice", signAt: ":8080", verifyAt: ":8080", replay: true, want: "did not advance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			request, c := f.consentPage(t)
			if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
				t.Fatalf("enrollment refused: %s", err)
			}
			at := func(o string) string {
				if strings.HasPrefix(o, ":") {
					u, _ := url.Parse(f.server.origin)
					return "https://" + u.Hostname() + o
				}
				return o
			}

			step, err := f.server.BeginStepUp(person())
			if err != nil {
				t.Fatalf("BeginStepUp: %v", err)
			}
			f.passkey.origin = at(tc.signAt)
			answer := f.passkey.answer(t, stepUpCeremony(t, step))
			err = f.server.finishStepUp(step, at(tc.verifyAt), answer)
			if tc.replay {
				if err != nil {
					t.Fatalf("first FinishStepUp: %v", err)
				}
				err = f.server.finishStepUp(step, at(tc.verifyAt), answer)
			}
			if tc.want == "" && err != nil {
				t.Fatalf("FinishStepUp: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("FinishStepUp = %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

func TestStepUpWithoutAPasskey(t *testing.T) {
	f := newFixture(t)
	if _, err := f.server.BeginStepUp(person()); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("BeginStepUp = %v, want ErrNoPasskey", err)
	}
}

// Under the passkey profile a person's passkeys are kept under their
// configured ID, which can differ from the tailnet subject the admin page
// resolves them to.
func TestStepUpSubject(t *testing.T) {
	f := newFixture(t)
	tailnet := person()
	if got := f.server.subjectOf(tailnet).Subject; got != tailnet.Subject {
		t.Errorf("tailnet profile subject = %q, want %q", got, tailnet.Subject)
	}
	f.server.profile = passkeyProfile{configured: []auth.Identity{{Subject: "configured", Email: strings.ToUpper(tailnet.Email)}}}
	if got := f.server.subjectOf(tailnet).Subject; got != "configured" {
		t.Errorf("passkey profile subject = %q, want the configured ID", got)
	}
}

func TestRegistration(t *testing.T) {
	newcomer := auth.Identity{Subject: "999", Email: "new@example.com", Claims: map[string]any{"name": "New"}}
	for _, tc := range []struct {
		name    string
		forge   bool
		replace bool
		before  int
		want    int
		wantErr string
	}{
		{name: "a first passkey", want: 1},
		{name: "beside one they hold", before: 1, want: 2},
		{name: "in place of the ones they hold", before: 1, replace: true, want: 1},
		{name: "an admin signature that does not verify", forge: true, wantErr: "signature does not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			request, c := f.consentPage(t)
			if err := f.answerWith(t, request, f.passkey.answer(t, c)); err != "" {
				t.Fatalf("admin enrollment refused: %s", err)
			}
			u, _ := url.Parse(f.server.origin)
			origin := "https://" + u.Hostname() + ":8080"
			for range tc.before {
				if err := f.tokens.AddPasskey(newcomer.Subject, testPasskeyFor(t), false); err != nil {
					t.Fatal(err)
				}
			}

			step, err := f.server.BeginStepUp(person())
			if err != nil {
				t.Fatalf("BeginStepUp: %v", err)
			}
			f.passkey.origin = origin
			signed := f.passkey.answer(t, stepUpCeremony(t, step))
			if tc.forge {
				other := newAuthenticator(t, origin)
				other.id, other.handle = f.passkey.id, f.passkey.handle
				signed = other.answer(t, stepUpCeremony(t, step))
			}
			reg, err := f.server.BeginRegistration(step, origin, signed, newcomer, tc.replace)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("BeginRegistration = %v, want an error naming %q", err, tc.wantErr)
				}
				if n := len(f.tokens.Passkeys(newcomer.Subject)); n != 0 {
					t.Errorf("%d passkeys enrolled after a refused step-up", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			var create pageCeremony
			create.Enroll = true
			if err := json.Unmarshal(reg.Options, &create.PublicKey); err != nil {
				t.Fatal(err)
			}
			key := newAuthenticator(t, origin)
			if err := f.server.FinishRegistration(reg, origin, key.answer(t, create)); err != nil {
				t.Fatalf("FinishRegistration: %v", err)
			}
			if n := len(f.tokens.Passkeys(newcomer.Subject)); n != tc.want {
				t.Errorf("%d passkeys enrolled, want %d", n, tc.want)
			}
			if handle := userHandle(newcomer); string(key.handle) != string(handle) {
				t.Error("the passkey was created for someone other than the user")
			}
		})
	}
}

func testPasskeyFor(t *testing.T) auth.Passkey {
	t.Helper()
	a := newAuthenticator(t, "https://unused.example")
	return auth.Passkey{ID: a.id, PublicKey: []byte("key"), BackupEligible: true}
}
