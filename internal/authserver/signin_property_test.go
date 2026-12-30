package authserver

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"hegel.dev/go/hegel"
)

// A sign-in signed by an enrolled passkey starts a session, and the same
// sign-in with any one byte of what the authenticator produced changed does
// not.
func TestSignInRefusesAnyAlteredAssertion(t *testing.T) {
	f := passkeyFixture(t)
	f.enrollPublicly(t, f.passkey, "you@example.com")
	fields := []string{"rawId", "clientDataJSON", "authenticatorData", "signature", "userHandle"}

	hegel.Test(t, func(ht *hegel.T) {
		request, ceremony := signInCeremony(t, f.publicRequest(http.MethodGet, GrantsPath, nil, nil).Body.String())
		var credential credentialJSON
		if err := json.Unmarshal([]byte(f.passkey.answer(t, ceremony)), &credential); err != nil {
			ht.Fatal(err)
		}

		field := hegel.Draw(ht, hegel.SampledFrom(append([]string{"none"}, fields...)))
		if field != "none" {
			target := map[string]*string{
				"rawId":             &credential.RawID,
				"clientDataJSON":    &credential.Response.ClientDataJSON,
				"authenticatorData": &credential.Response.AuthenticatorData,
				"signature":         &credential.Response.Signature,
				"userHandle":        credential.Response.UserHandle,
			}[field]
			raw, err := base64.RawURLEncoding.DecodeString(*target)
			if err != nil {
				ht.Fatal(err)
			}
			at := hegel.Draw(ht, hegel.Integers(0, len(raw)-1))
			raw[at] ^= byte(hegel.Draw(ht, hegel.Integers(1, 255)))
			*target = base64.RawURLEncoding.EncodeToString(raw)
		}

		posted, err := json.Marshal(credential)
		if err != nil {
			ht.Fatal(err)
		}
		rec := f.publicRequest(http.MethodPost, SignInPath, url.Values{"request": {request}, "credential": {string(posted)}}, nil)
		if accepted := rec.Code == http.StatusNoContent; accepted != (field == "none") {
			ht.Fatalf("sign-in with %s altered = %d: %s", field, rec.Code, rec.Body.String())
		}
	})
}
