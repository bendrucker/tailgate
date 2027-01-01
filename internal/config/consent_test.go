package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseConsent(t *testing.T) {
	you := Person{ID: "you", Email: "you@example.com", Name: "You"}
	for _, tc := range []struct {
		name     string
		stateDir string
		consent  Consent
		want     string
	}{
		{name: "the tailnet profile by default"},
		{name: "the tailnet profile named", consent: Consent{Identity: IdentityTailnet}},
		{name: "the passkey profile", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you}}},
		{name: "an unknown profile", consent: Consent{Identity: "tailnet"}, want: "not one of"},
		{name: "people under the tailnet profile", consent: Consent{People: []Person{you}}, want: "only read under"},
		{name: "the passkey profile without state_dir", consent: Consent{Identity: IdentityPasskey, People: []Person{you}}, want: "needs node.state_dir"},
		{name: "the passkey profile with nobody", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey}, want: "at least one"},
		{name: "a person with no id", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{{Email: "you@example.com"}}}, want: "people[0].id"},
		{name: "a person with no email", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{{ID: "you"}}}, want: "people[0].email"},
		{name: "an id with surrounding space", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{{ID: "you ", Email: "you@example.com"}}}, want: "people[0].id"},
		{name: "an id listed twice", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you, {ID: "you", Email: "other@example.com"}}}, want: "listed twice"},
		{name: "an email listed twice in another case", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you, {ID: "other", Email: "You@Example.com"}}}, want: "listed twice"},
		{name: "a grant lifetime", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you}, GrantLifetime: "2160h"}},
		{name: "a grant lifetime in days", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you}, GrantLifetime: "90d"}, want: "grant_lifetime"},
		{name: "a grant lifetime under an access token's", stateDir: "/var/lib/tailgate", consent: Consent{Identity: IdentityPasskey, People: []Person{you}, GrantLifetime: "59m"}, want: "shorter than"},
		{name: "a grant lifetime under the tailnet profile", consent: Consent{GrantLifetime: "720h"}, want: "only read under"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{Node: Node{Hostname: "tailgate", Port: 443, StateDir: tc.stateDir}, Consent: tc.consent}
			_, err := d.parse()
			if tc.want == "" && err != nil {
				t.Fatalf("parse: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("parse error = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

func TestConsentLifetime(t *testing.T) {
	for _, tc := range []struct {
		name    string
		consent Consent
		want    time.Duration
	}{
		{name: "the tailnet profile has none"},
		{name: "the passkey profile defaults to 30 days", consent: Consent{Identity: IdentityPasskey}, want: 30 * 24 * time.Hour},
		{name: "the passkey profile as configured", consent: Consent{Identity: IdentityPasskey, GrantLifetime: "2160h"}, want: 90 * 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.consent.Lifetime()
			if err != nil || got != tc.want {
				t.Errorf("Lifetime = %s, %v, want %s", got, err, tc.want)
			}
		})
	}
}
