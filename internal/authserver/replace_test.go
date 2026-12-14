package authserver

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"

	"github.com/bendrucker/tailgate/internal/auth"
)

var replaceField = regexp.MustCompile(`name="replace" value="([^"]+)"`)

// offered renders a consent page for query and returns its request handle and
// the values of its replace choices.
func (f *fixture) offered(t *testing.T, query url.Values) (string, []string) {
	t.Helper()
	rec := f.get(AuthorizePath, query, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	var choices []string
	for _, match := range replaceField.FindAllStringSubmatch(page, -1) {
		choices = append(choices, match[1])
	}
	return requestField.FindStringSubmatch(page)[1], choices
}

// decide approves request with the replace choice and returns the redirect's
// query.
func (f *fixture) decide(t *testing.T, request, replace string) url.Values {
	t.Helper()
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}, "replace": {replace}}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /authorize = %d: %s", rec.Code, rec.Body.String())
	}
	return redirectQuery(t, rec, callback)
}

func (f *fixture) live(t *testing.T, tokens tokenBody) bool {
	t.Helper()
	_, err := f.tokens.Verify(t.Context(), tokens.AccessToken, testResource)
	if err != nil && !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("Verify: %v", err)
	}
	return err == nil
}

func TestConsentOffersNothingToReplaceAtFirst(t *testing.T) {
	f := newFixture(t)
	if _, choices := f.offered(t, f.authorizeQuery()); len(choices) != 0 {
		t.Errorf("first consent page offers %v to replace", choices)
	}
}

func TestConsentReplacesTheChosenGrant(t *testing.T) {
	f := newFixture(t)
	first := f.redeem(t, f.codeForm(f.authorize(t)))
	f.clock.Advance(time.Minute)
	second := f.redeem(t, f.codeForm(f.authorize(t)))
	grants := f.tokens.Grants(personSubject())
	if len(grants) != 2 {
		t.Fatalf("grants = %d, want two", len(grants))
	}
	// Grants lists the newest approval first, so the first approval is last.
	firstID := grants[1].ID

	request, choices := f.offered(t, f.authorizeQuery())
	if want := []string{grants[0].ID, firstID, keepGrants}; !slices.Equal(choices, want) {
		t.Fatalf("consent page offers %v, want %v", choices, want)
	}
	code := f.decide(t, request, firstID).Get("code")
	if code == "" {
		t.Fatal("approval issued no code")
	}
	if !f.live(t, first) {
		t.Fatal("the replaced grant was revoked before the code was redeemed")
	}

	third := f.redeem(t, f.codeForm(code))
	if f.live(t, first) {
		t.Error("the replaced grant's access token still verifies")
	}
	refresh := f.post(TokenPath, url.Values{"grant_type": {"refresh_token"}, "client_id": {f.clientID}, "refresh_token": {first.RefreshToken}}, false)
	if code, _ := oauthError(t, refresh); code != "invalid_grant" {
		t.Errorf("refresh of the replaced grant = %q, want invalid_grant", code)
	}
	for name, tokens := range map[string]tokenBody{"the grant not chosen": second, "the new grant": third} {
		if !f.live(t, tokens) {
			t.Errorf("%s was revoked", name)
		}
	}
}

func TestConsentKeepsEveryGrant(t *testing.T) {
	for name, replace := range map[string]string{"keep": keepGrants, "no choice": ""} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			first := f.redeem(t, f.codeForm(f.authorize(t)))
			request, _ := f.offered(t, f.authorizeQuery())
			form := url.Values{"request": {request}, "decision": {"approve"}}
			if replace != "" {
				form.Set("replace", replace)
			}
			rec := f.post(AuthorizePath, form, true)
			second := f.redeem(t, f.codeForm(redirectQuery(t, rec, callback).Get("code")))
			if !f.live(t, first) || !f.live(t, second) {
				t.Error("keeping both revoked a grant")
			}
		})
	}
}

func TestConsentRefusesAGrantItDidNotOffer(t *testing.T) {
	f := newFixture(t)
	first := f.redeem(t, f.codeForm(f.authorize(t)))

	// A grant for another upstream is the person's own, but this page did not
	// offer it.
	other := f.authorizeQuery()
	other.Set("resource", origin+"/mcp/other")
	request, choices := f.offered(t, other)
	if len(choices) != 0 {
		t.Fatalf("consent page for another upstream offers %v", choices)
	}
	firstID := f.tokens.Grants(personSubject())[0].ID
	query := f.decide(t, request, firstID)
	if query.Get("error") != "access_denied" || query.Get("code") != "" {
		t.Errorf("approval naming an unoffered grant = %v, want access_denied", query)
	}
	if !f.live(t, first) {
		t.Error("an unoffered grant was revoked")
	}
}

func TestConsentOffersOnlyThePersonsGrants(t *testing.T) {
	f := newFixture(t)
	f.redeem(t, f.codeForm(f.authorize(t)))
	stranger := person()
	stranger.UserProfile = &tailcfg.UserProfile{ID: 999, LoginName: "someone@example.com"}
	f.identify.who = stranger
	if _, choices := f.offered(t, f.authorizeQuery()); len(choices) != 0 {
		t.Errorf("consent page offers another person's grants: %v", choices)
	}
}

func TestConsentPageDescribesTheChoice(t *testing.T) {
	f := newFixture(t)
	f.redeem(t, f.codeForm(f.authorize(t)))
	page := f.get(AuthorizePath, f.authorizeQuery(), true).Body.String()
	for _, want := range []string{"Claude already has a token for docs", "Replace the one approved", "Last refreshed", "Keep both", "formnovalidate"} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
}

func personSubject() string {
	return strconv.FormatInt(int64(person().UserProfile.ID), 10)
}
