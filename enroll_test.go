package main

import (
	"testing"

	"github.com/bendrucker/tailgate/internal/config"
)

func TestEnrollHint(t *testing.T) {
	for _, tc := range []struct {
		name    string
		consent config.Consent
		want    string
	}{
		{
			name:    "tailnet profile",
			consent: config.Consent{},
			want:    "Open the link from a tailnet device signed in as you@example.com within 15 minutes. It works once.",
		},
		{
			name:    "passkey profile",
			consent: config.Consent{Identity: config.IdentityPasskey},
			want:    "Send the link only to you@example.com: the first browser to open it within 15 minutes enrolls a passkey for them. It works once.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := enrollHint(tc.consent, "you@example.com"); got != tc.want {
				t.Errorf("enrollHint = %q, want %q", got, tc.want)
			}
		})
	}
}
