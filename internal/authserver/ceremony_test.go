package authserver

import (
	"encoding/json"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
)

// pageOf is the ceremony as the page passes it to the browser.
func pageOf(t testing.TB, cer ceremony, options map[string]any) pageCeremony {
	t.Helper()
	var page pageCeremony
	if err := json.Unmarshal(mustJSON(map[string]any{"enroll": cer.registers(), "publicKey": options}), &page); err != nil {
		t.Fatal(err)
	}
	return page
}

func newCeremonies(t testing.TB) (ceremonies, *auth.Tokens) {
	t.Helper()
	rp, err := newRelyingParty("https://" + testFQDN)
	if err != nil {
		t.Fatal(err)
	}
	tokens := auth.NewTokens()
	return ceremonies{rp: rp, tokens: tokens}, tokens
}

func TestCeremonies(t *testing.T) {
	other := tailnetIdentity("67890", "other@example.com", "Other")
	for _, tc := range []struct {
		name    string
		run     func(t *testing.T, c ceremonies, device *authenticator) error
		refused bool
		// passkeys is how many passkeys the person holds afterwards.
		passkeys int
	}{
		{
			name: "first approval enrolls the passkey",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				cer, options := c.approval(person())
				if cer.kind != ceremonyFirstUse {
					t.Errorf("kind = %d, want first use", cer.kind)
				}
				_, err := c.finish(cer, device.answer(t, pageOf(t, cer, options)))
				return err
			},
			passkeys: 1,
		},
		{
			name: "later approval signs with the enrolled passkey",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.approval(person())
				if cer.kind != ceremonyApprove {
					t.Errorf("kind = %d, want approve", cer.kind)
				}
				got, err := c.finish(cer, device.answer(t, pageOf(t, cer, options)))
				if got.Subject != person().Subject {
					t.Errorf("approval proved %q, want %q", got.Subject, person().Subject)
				}
				return err
			},
			passkeys: 1,
		},
		{
			name: "replayed approval is refused",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.approval(person())
				answer := device.answer(t, pageOf(t, cer, options))
				if _, err := c.finish(cer, answer); err != nil {
					t.Fatalf("first answer: %v", err)
				}
				_, err := c.finish(cer, answer)
				return err
			},
			refused:  true,
			passkeys: 1,
		},
		{
			name: "sign-in names the person by user handle",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.signIn([]auth.Identity{other, person()})
				got, err := c.finish(cer, device.answer(t, pageOf(t, cer, options)))
				if got.Subject != person().Subject {
					t.Errorf("sign-in proved %q, want %q", got.Subject, person().Subject)
				}
				return err
			},
			passkeys: 1,
		},
		{
			name: "sign-in by someone not configured is refused",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.signIn([]auth.Identity{other})
				_, err := c.finish(cer, device.answer(t, pageOf(t, cer, options)))
				return err
			},
			refused:  true,
			passkeys: 1,
		},
		{
			name: "enrollment adds beside the passkeys held",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.enrollment(person(), false)
				if _, ok := options["excludeCredentials"]; !ok {
					t.Error("enrollment beside a passkey does not exclude it")
				}
				_, err := c.finish(cer, newAuthenticator(t, device.origin).answer(t, pageOf(t, cer, options)))
				return err
			},
			passkeys: 2,
		},
		{
			name: "enrollment with replace takes the place of the passkeys held",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				enroll(t, c, device)
				cer, options := c.enrollment(person(), true)
				if _, ok := options["excludeCredentials"]; ok {
					t.Error("replacing enrollment excludes the passkey it replaces")
				}
				_, err := c.finish(cer, newAuthenticator(t, device.origin).answer(t, pageOf(t, cer, options)))
				return err
			},
			passkeys: 1,
		},
		{
			name: "first-use enrollment beside a passkey is refused",
			run: func(t *testing.T, c ceremonies, device *authenticator) error {
				t.Helper()
				cer, options := c.approval(person())
				enroll(t, c, device)
				_, err := c.finish(cer, newAuthenticator(t, device.origin).answer(t, pageOf(t, cer, options)))
				return err
			},
			refused:  true,
			passkeys: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, tokens := newCeremonies(t)
			device := newAuthenticator(t, c.rp.origin)
			if err := tc.run(t, c, device); (err != nil) != tc.refused {
				t.Fatalf("finish = %v, want refused %t", err, tc.refused)
			}
			if got := len(tokens.Passkeys(person().Subject)); got != tc.passkeys {
				t.Errorf("person holds %d passkeys, want %d", got, tc.passkeys)
			}
		})
	}
}

// enroll gives the person device's passkey with a code-less first use.
func enroll(t *testing.T, c ceremonies, device *authenticator) {
	t.Helper()
	cer, options := c.approval(person())
	if _, err := c.finish(cer, device.answer(t, pageOf(t, cer, options))); err != nil {
		t.Fatalf("enroll: %v", err)
	}
}
