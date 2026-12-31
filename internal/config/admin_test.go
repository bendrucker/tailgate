package config

import (
	"strings"
	"testing"
)

func TestParseAdmin(t *testing.T) {
	for _, tc := range []struct {
		name  string
		admin *Admin
		want  string
	}{
		{name: "no console"},
		{name: "a console on its own port", admin: &Admin{Port: 8080, People: []string{"you@example.com"}}},
		{name: "a console on the funnel port", admin: &Admin{Port: 443, People: []string{"you@example.com"}}, want: "port of its own"},
		{name: "a port out of range", admin: &Admin{Port: 70000, People: []string{"you@example.com"}}, want: "not a TCP port"},
		{name: "nobody admitted", admin: &Admin{Port: 8080}, want: "admit nobody"},
		{name: "a login with surrounding space", admin: &Admin{Port: 8080, People: []string{" you@example.com"}}, want: "people[0]"},
		{name: "a login listed twice in another case", admin: &Admin{Port: 8080, People: []string{"you@example.com", "You@Example.com"}}, want: "listed twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{Node: Node{Hostname: "tailgate", Port: 443}, Admin: tc.admin}
			cfg, err := d.parse()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if cfg.Admin != tc.admin {
					t.Errorf("Admin = %v, want %v", cfg.Admin, tc.admin)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parse error = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

func TestAdmits(t *testing.T) {
	admin := &Admin{Port: 8080, People: []string{"you@example.com"}}
	for _, tc := range []struct {
		name  string
		admin *Admin
		login string
		want  bool
	}{
		{name: "a listed login", admin: admin, login: "you@example.com", want: true},
		{name: "a listed login in another case", admin: admin, login: "YOU@example.com", want: true},
		{name: "an unlisted login", admin: admin, login: "other@example.com"},
		{name: "an empty login", admin: admin},
		{name: "no console", login: "you@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.admin.Admits(tc.login); got != tc.want {
				t.Errorf("Admits(%q) = %v, want %v", tc.login, got, tc.want)
			}
		})
	}
}
