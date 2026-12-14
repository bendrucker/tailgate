package authserver

import (
	"bytes"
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

// A redirect to a host other than the client's own is called out above the
// buttons, not left to the folded request details.
func TestConsentRedirectWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		redirect string
		warn     bool
	}{
		{"same host", "client.example.com", false},
		{"other host", "127.0.0.1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			page := consentPage{ClientName: "Claude", ClientHost: "client.example.com", RedirectHost: tc.redirect, Upstream: "docs"}
			if err := pages.ExecuteTemplate(&body, "consent", page); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(body.String(), `class="callout warn"`); got != tc.warn {
				t.Errorf("redirect warning shown = %v, want %v", got, tc.warn)
			}
		})
	}
}
