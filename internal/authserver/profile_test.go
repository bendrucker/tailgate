package authserver

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

func TestConsentProfileIdentify(t *testing.T) {
	peer := netip.MustParseAddrPort("100.64.0.2:41641")
	tagged := &auth.UnidentifiedError{Reason: "a tagged node cannot authorize a client"}
	tailnet := func(f *fakeIdentify) consentProfile {
		return tailnetProfile{resolve: f.identify, logger: slog.New(slog.DiscardHandler)}
	}
	sessions := newTable[session](maxSessions, sessionTTL, time.Now)
	known, _ := sessions.put(session{subject: person().Subject})
	removed, _ := sessions.put(session{subject: "removed-from-config"})
	passkey := passkeyProfile{configured: []auth.Identity{person()}, sessions: sessions}

	for _, tc := range []struct {
		name    string
		profile consentProfile
		peer    netip.AddrPort
		cookie  string
		want    auth.Identity
		// refusal is the error identify refuses with, nil when it names want.
		refusal error
		admits  bool
	}{
		{name: "tailnet peer", profile: tailnet(&fakeIdentify{who: person()}), peer: peer, want: person(), admits: true},
		{name: "tailnet without a peer", profile: tailnet(&fakeIdentify{who: person()}), refusal: errNoPeer},
		{name: "tailnet peer refused", profile: tailnet(&fakeIdentify{err: tagged}), peer: peer, refusal: tagged, admits: true},
		{name: "passkey session", profile: passkey, cookie: known, want: person(), admits: true},
		{name: "passkey without a session", profile: passkey, refusal: errSignIn, admits: true},
		{name: "passkey session for someone no longer configured", profile: passkey, cookie: removed, refusal: errSignIn, admits: true},
		{name: "passkey session ignores the tailnet peer", profile: passkey, peer: peer, refusal: errSignIn, admits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, AuthorizePath, nil)
			if tc.peer.IsValid() {
				r = r.WithContext(auth.WithPeerAddr(r.Context(), tc.peer))
			}
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tc.cookie})
			}
			if got := tc.profile.admits(r); got != tc.admits {
				t.Errorf("admits = %t, want %t", got, tc.admits)
			}
			got, err := tc.profile.identify(r)
			if !errors.Is(err, tc.refusal) {
				t.Fatalf("identify error = %v, want %v", err, tc.refusal)
			}
			if got.Subject != tc.want.Subject {
				t.Errorf("identify = %q, want %q", got.Subject, tc.want.Subject)
			}
		})
	}
}

func TestConsentProfileEnrollable(t *testing.T) {
	passkey := passkeyProfile{configured: []auth.Identity{person()}}
	for _, tc := range []struct {
		name    string
		profile consentProfile
		email   string
		ok      bool
	}{
		{name: "anyone on the tailnet", profile: tailnetProfile{}, email: "stranger@example.com", ok: true},
		{name: "configured person in any case", profile: passkey, email: "YOU@example.com", ok: true},
		{name: "person not configured", profile: passkey, email: "stranger@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.profile.enrollable(tc.email); (err == nil) != tc.ok {
				t.Errorf("enrollable(%q) = %v, want ok %t", tc.email, err, tc.ok)
			}
		})
	}
}
