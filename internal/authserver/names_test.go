package authserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// approveNamed answers a consent page with the replace choice and name, and
// redeems the code.
func (f *fixture) approveNamed(t *testing.T, replace, name string) {
	t.Helper()
	request, _ := f.offered(t, f.authorizeQuery())
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}, "replace": {replace}, "name": {name}}, true)
	query := redirectQuery(t, rec, callback)
	if query.Get("error") != "" {
		t.Fatalf("approval redirected with error %q: %s", query.Get("error"), query.Get("error_description"))
	}
	f.redeem(t, f.codeForm(query.Get("code")))
}

func (f *fixture) names(t *testing.T) []string {
	t.Helper()
	var names []string
	for _, g := range f.tokens.Grants(personSubject()) {
		names = append(names, g.Name)
	}
	return names
}

func TestConsentNamesTheGrant(t *testing.T) {
	f := newFixture(t)
	f.approveNamed(t, "", "  Work ")
	if got := f.names(t); len(got) != 1 || got[0] != "Work" {
		t.Fatalf("names = %q, want [Work]", got)
	}

	f.clock.Advance(3 * 24 * time.Hour)
	page := f.get(AuthorizePath, f.authorizeQuery(), true).Body.String()
	for _, want := range []string{"Replace <b>Work</b>", "Approved <time title=", ">3 days ago</time>"} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
}

// Replacing a named grant without naming the new one keeps the name, and a
// name given replaces it.
func TestConsentReplacementKeepsTheName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		given string
		want  string
	}{
		{name: "no name given", want: "Work"},
		{name: "a new name given", given: "Laptop", want: "Laptop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.approveNamed(t, "", "Work")
			old := f.tokens.Grants(personSubject())[0].ID
			f.clock.Advance(time.Minute)
			f.approveNamed(t, old, tc.given)
			if got := f.names(t); len(got) != 1 || got[0] != tc.want {
				t.Errorf("names = %q, want [%s]", got, tc.want)
			}
		})
	}
}

func TestConsentRefusesAnInvalidName(t *testing.T) {
	f := newFixture(t)
	request, _ := f.offered(t, f.authorizeQuery())
	rec := f.post(AuthorizePath, url.Values{"request": {request}, "decision": {"approve"}, "name": {"Work\x1b[31m"}}, true)
	if query := redirectQuery(t, rec, callback); query.Get("error") != "access_denied" || query.Get("code") != "" {
		t.Errorf("approval with a control character in its name = %v, want access_denied", query)
	}
}

func (f *fixture) rename(grant, name, origin string, who auth.Identity) *httptest.ResponseRecorder {
	f.identify.who = who
	form := url.Values{"action": {renameAction}, "grant": {grant}, "name": {name}}
	req := httptest.NewRequest(http.MethodPost, GrantsPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, onTailnet(req))
	return rec
}

func TestGrantsRename(t *testing.T) {
	f := newFixture(t)
	tokens := f.redeem(t, f.codeForm(f.authorize(t)))
	id := f.listedGrants(t)[0]

	rec := f.rename(id, "Personal", origin, person())
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != GrantsPath {
		t.Fatalf("rename = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	page := f.get(GrantsPath, nil, true).Body.String()
	for _, want := range []string{"<b>Personal</b>", `value="Personal"`, "· docs · approved"} {
		if !strings.Contains(page, want) {
			t.Errorf("grants page lacks %q:\n%s", want, page)
		}
	}
	if !f.live(t, tokens) {
		t.Error("renaming revoked the grant")
	}
}

func TestGrantsRenameRefusals(t *testing.T) {
	stranger := tailnetIdentity("999", "someone@example.com", "")
	for _, tc := range []struct {
		name   string
		origin string
		who    auth.Identity
		grant  string
		label  string
		status int
	}{
		{name: "no origin", who: person(), label: "Work", status: http.StatusForbidden},
		{name: "another person's grant", origin: origin, who: stranger, label: "Work", status: http.StatusNotFound},
		{name: "unknown grant", origin: origin, who: person(), grant: "nope", label: "Work", status: http.StatusNotFound},
		{name: "too long", origin: origin, who: person(), label: strings.Repeat("w", auth.MaxGrantNameLength+1), status: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tokens := f.redeem(t, f.codeForm(f.authorize(t)))
			grant := tc.grant
			if grant == "" {
				grant = f.listedGrants(t)[0]
			}
			if rec := f.rename(grant, tc.label, tc.origin, tc.who); rec.Code != tc.status {
				t.Errorf("rename = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if got := f.names(t); len(got) != 1 || got[0] != "" {
				t.Errorf("refused rename named the grant %q", got)
			}
			if !f.live(t, tokens) {
				t.Error("refused rename revoked the grant")
			}
		})
	}
}

func TestRelativeTime(t *testing.T) {
	now := time.Date(2026, time.December, 31, 12, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		name string
		ago  time.Duration
		want string
	}{
		{name: "seconds", ago: 30 * time.Second, want: "just now"},
		{name: "a clock running behind", ago: -time.Minute, want: "just now"},
		{name: "one minute", ago: time.Minute, want: "1 minute ago"},
		{name: "minutes", ago: 59 * time.Minute, want: "59 minutes ago"},
		{name: "hours", ago: 23 * time.Hour, want: "23 hours ago"},
		{name: "a day", ago: 30 * time.Hour, want: "yesterday"},
		{name: "days", ago: 29 * 24 * time.Hour, want: "29 days ago"},
		{name: "this year", ago: 60 * 24 * time.Hour, want: "on Nov 1"},
		{name: "last year", ago: 400 * 24 * time.Hour, want: "on Nov 26, 2025"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := relativeTime(now.Add(-tc.ago), now); got != tc.want {
				t.Errorf("relativeTime = %q, want %q", got, tc.want)
			}
		})
	}
}
