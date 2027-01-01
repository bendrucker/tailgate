package authserver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// grantField matches each grant's revoke form, whose grant field comes first.
var grantField = regexp.MustCompile(`action="/grants"><input type="hidden" name="grant" value="([^"]+)"`)

func (f *fixture) revoke(grant, origin string, who auth.Identity) *httptest.ResponseRecorder {
	f.identify.who = who
	req := httptest.NewRequest(http.MethodPost, GrantsPath, strings.NewReader(url.Values{"grant": {grant}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, onTailnet(req))
	return rec
}

func (f *fixture) listedGrants(t *testing.T) []string {
	t.Helper()
	rec := f.get(GrantsPath, nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /grants = %d: %s", rec.Code, rec.Body.String())
	}
	var ids []string
	for _, match := range grantField.FindAllStringSubmatch(rec.Body.String(), -1) {
		ids = append(ids, match[1])
	}
	return ids
}

func TestGrantsListAndRevoke(t *testing.T) {
	f := newFixture(t)
	tokens := f.redeem(t, f.codeForm(f.authorize(t)))

	ids := f.listedGrants(t)
	if len(ids) != 1 {
		t.Fatalf("listed grants = %v, want one", ids)
	}
	page := f.get(GrantsPath, nil, true).Body.String()
	for _, want := range []string{"Connected clients", "127.0.0.1", "<span>docs · approved", "You, you@example.com"} {
		if !strings.Contains(page, want) {
			t.Errorf("grants page lacks %q:\n%s", want, page)
		}
	}

	rec := f.revoke(ids[0], origin, person())
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != GrantsPath {
		t.Fatalf("POST /grants = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if _, err := f.tokens.Verify(t.Context(), tokens.AccessToken, testResource); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("access token survived revocation: %v", err)
	}
	if ids := f.listedGrants(t); len(ids) != 0 {
		t.Errorf("revoked grant still listed: %v", ids)
	}
	refresh := f.post(TokenPath, url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {tokens.RefreshToken}}, false)
	if code := oauthError(t, refresh); code != "invalid_grant" {
		t.Errorf("refresh after revocation = %q, want invalid_grant", code)
	}
}

func TestGrantsRevokeRefusals(t *testing.T) {
	stranger := tailnetIdentity("999", "someone@example.com", "")
	for _, tc := range []struct {
		name   string
		origin string
		who    auth.Identity
		grant  string
		status int
	}{
		{name: "no origin", who: person(), status: http.StatusForbidden},
		{name: "another origin", origin: "https://evil.example.com", who: person(), status: http.StatusForbidden},
		{name: "another person's grant", origin: origin, who: stranger, status: http.StatusNotFound},
		{name: "unknown grant", origin: origin, who: person(), grant: "nope", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tokens := f.redeem(t, f.codeForm(f.authorize(t)))
			grant := tc.grant
			if grant == "" {
				grant = f.listedGrants(t)[0]
			}
			if rec := f.revoke(grant, tc.origin, tc.who); rec.Code != tc.status {
				t.Errorf("POST /grants = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if _, err := f.tokens.Verify(t.Context(), tokens.AccessToken, testResource); err != nil {
				t.Errorf("refused revocation revoked anyway: %v", err)
			}
		})
	}
}

// Over Funnel there is no person to list grants for.
func TestGrantsRefusedOffTailnet(t *testing.T) {
	f := newFixture(t)
	if rec := f.get(GrantsPath, nil, false); rec.Code != http.StatusForbidden {
		t.Errorf("GET /grants off tailnet = %d, want 403", rec.Code)
	}
	if rec := f.post(GrantsPath, url.Values{"grant": {"x"}}, false); rec.Code != http.StatusForbidden {
		t.Errorf("POST /grants off tailnet = %d, want 403", rec.Code)
	}
}

// Each person sees only their own grants.
func TestGrantsListOnlyTheCallers(t *testing.T) {
	f := newFixture(t)
	f.redeem(t, f.codeForm(f.authorize(t)))
	f.identify.who = tailnetIdentity("999", "someone@example.com", "")
	if ids := f.listedGrants(t); len(ids) != 0 {
		t.Errorf("another person's grants listed: %v", ids)
	}
}

func TestGrantsShowTheApprovingDevice(t *testing.T) {
	const unrecorded = "Approving device not recorded"
	for _, tc := range []struct {
		name   string
		device auth.Device
		want   string
		absent string
	}{
		{name: "device and when it was added", device: auth.Device{ID: "n1", Name: "laptop", Added: time.Unix(1_800_000_000, 0).Add(-2 * time.Hour)}, want: "From laptop · joined <time", absent: unrecorded},
		{name: "device with no date", device: auth.Device{ID: "n1", Name: "laptop"}, want: "From laptop</span>", absent: unrecorded},
		{name: "grant from before devices were recorded", want: unrecorded, absent: "From "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			who := person()
			who.Origin.Device = tc.device
			f.identify.set(who, nil)
			f.redeem(t, f.codeForm(f.authorize(t)))

			page := f.get(GrantsPath, nil, true).Body.String()
			if !strings.Contains(page, tc.want) || strings.Contains(page, tc.absent) {
				t.Errorf("grants page lacks %q or shows %q:\n%s", tc.want, tc.absent, page)
			}
		})
	}
}
