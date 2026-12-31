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
			err = f.server.FinishStepUp(step, at(tc.verifyAt), answer)
			if tc.replay {
				if err != nil {
					t.Fatalf("first FinishStepUp: %v", err)
				}
				err = f.server.FinishStepUp(step, at(tc.verifyAt), answer)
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
	if got := f.server.subjectOf(tailnet); got != tailnet.Subject {
		t.Errorf("tailnet profile subject = %q, want %q", got, tailnet.Subject)
	}
	f.server.people = []auth.Identity{{Subject: "configured", Email: strings.ToUpper(tailnet.Email)}}
	if got := f.server.subjectOf(tailnet); got != "configured" {
		t.Errorf("passkey profile subject = %q, want the configured ID", got)
	}
}
