package authserver

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

func TestInitial(t *testing.T) {
	for in, want := range map[string]string{
		"claude.ai":   "c",
		"ünicode.com": "ü",
		"":            "",
		"\xffbad":     "",
	} {
		if got := initial(in); got != want {
			t.Errorf("initial(%q) = %q, want %q", in, got, want)
		}
	}
}

// The underlying error is folded under Technical details, apart from the
// sentence a person reads, and the section is left out when there is none.
func TestErrorPageTechnical(t *testing.T) {
	for _, tc := range []struct {
		name      string
		page      errorPage
		technical bool
	}{
		{"with error", errorPage{Title: "Not identified", Detail: "tailgate could not tell who is asking.", Technical: "peer not found"}, true},
		{"without error", errorPage{Title: "Grant not found", Detail: "The grant has already expired or been revoked."}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			if err := pages.ExecuteTemplate(&body, "error", tc.page); err != nil {
				t.Fatal(err)
			}
			page := body.String()
			if !strings.Contains(page, tc.page.Detail) {
				t.Errorf("page lacks the detail %q", tc.page.Detail)
			}
			if got := strings.Contains(page, "<summary>Technical details</summary>"); got != tc.technical {
				t.Errorf("technical details shown = %v, want %v:\n%s", got, tc.technical, page)
			}
			if tc.technical && !strings.Contains(page, "<code>"+tc.page.Technical+"</code>") {
				t.Errorf("page does not show the error %q in its technical details", tc.page.Technical)
			}
		})
	}
}

// The page names where the code goes ahead of the folded request details,
// whatever the redirect is, and warns when that is not the client's own host.
func TestConsentShowsTheRedirect(t *testing.T) {
	for _, tc := range []struct {
		name     string
		redirect string
		shows    string
		warns    string
	}{
		{"client's own host", "https://client.example.com/cb", "Returns to client.example.com", ""},
		{"other host", "https://other.example.com/cb", "Returns to other.example.com", "Sends you back to <b>other.example.com</b>, not client.example.com."},
		{"localhost", "http://localhost:4100/cb", "Returns to localhost:4100", "Sends the code to <b>localhost:4100</b>, a program on the computer"},
		{"loopback address", "http://[::1]:4100/cb", "Returns to [::1]:4100", "Sends the code to <b>[::1]:4100</b>, a program on the computer"},
		{"app scheme", "com.example.app:/cb", "through com.example.app: links", "whichever app on this device opens <b>com.example.app:</b> links"},
		{"app scheme with an authority", "example://client.example.com/cb", "through example: links", "whichever app on this device opens <b>example:</b> links"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			redirect, err := url.Parse(tc.redirect)
			if err != nil {
				t.Fatal(err)
			}
			var body bytes.Buffer
			page := consentPage{ClientName: "Claude", ClientHost: "client.example.com", Redirect: redirectTargetOf(redirect), Upstream: "docs"}
			if err := pages.ExecuteTemplate(&body, "consent", page); err != nil {
				t.Fatal(err)
			}
			visible, folded, ok := strings.Cut(body.String(), "<details>")
			if !ok {
				t.Fatal("the page has no folded details")
			}
			if !strings.Contains(visible, tc.shows) {
				t.Errorf("page does not show %q ahead of the details:\n%s", tc.shows, visible)
			}
			if got := strings.Contains(visible, `class="callout warn"`); got != (tc.warns != "") {
				t.Errorf("redirect warning shown = %v, want %v", got, !got)
			}
			if !strings.Contains(visible, tc.warns) {
				t.Errorf("page does not warn %q:\n%s", tc.warns, visible)
			}
			if !strings.Contains(folded, "<code>"+tc.redirect+"</code>") {
				t.Errorf("details do not give the whole redirect URI %s", tc.redirect)
			}
		})
	}
}

// A person with no passkey on record is told that approving registers one,
// and what it means if they have approved before. One with a passkey is only
// told it will be asked for.
func TestConsentEnrollmentNotice(t *testing.T) {
	for _, tc := range []struct {
		name   string
		enroll bool
	}{
		{"no passkey on record", true},
		{"passkey on record", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			page := consentPage{ClientName: "Claude", ClientHost: "client.example.com", Redirect: redirectTarget{Host: "client.example.com"}, Upstream: "docs", Enroll: tc.enroll}
			if err := pages.ExecuteTemplate(&body, "consent", page); err != nil {
				t.Fatal(err)
			}
			for _, notice := range []string{
				`class="callout warn enroll"`,
				"tailgate has no passkey on record for you.",
				"registers this device's passkey as yours",
				"tailgate's record was reset",
			} {
				if got := strings.Contains(body.String(), notice); got != tc.enroll {
					t.Errorf("page contains %q = %v, want %v", notice, got, tc.enroll)
				}
			}
			if got := strings.Contains(body.String(), "Approving asks for your tailgate passkey."); got == tc.enroll {
				t.Errorf("page says the passkey on record will be asked for = %v, want %v", got, !tc.enroll)
			}
		})
	}
}
