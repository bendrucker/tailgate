package config

import (
	"bytes"
	"encoding/json"
	"testing"

	"hegel.dev/go/hegel"
)

// A policy loads exactly when every allow condition names a sub or an email,
// whatever claims sit beside it or stand alone.
func TestPolicyLoadsOnlyWhenEveryConditionNamesAPerson(t *testing.T) {
	matches := hegel.Composite(func(tc hegel.TestCase) Match {
		m := Match{
			Subject: hegel.Draw(tc, hegel.FromRegex(`([1-9][0-9]{0,6})?`, true)),
			Email:   hegel.Draw(tc, hegel.FromRegex(`([a-z]{1,6}@example\.com)?`, true)),
		}
		for _, claim := range MatchClaims {
			if hegel.Draw(tc, hegel.Booleans()) {
				if m.Claim == nil {
					m.Claim = map[string]string{}
				}
				m.Claim[claim] = hegel.Draw(tc, hegel.FromRegex(`[a-z]{1,6}`, true))
			}
		}
		return m
	})

	hegel.Test(t, func(ht *hegel.T) {
		var policy []Rule
		for _, upstream := range []string{"github", "files"} {
			allow := hegel.Draw(ht, hegel.Lists(matches).MaxSize(3))
			if len(allow) > 0 {
				policy = append(policy, Rule{Upstream: upstream, Allow: allow})
			}
		}
		raw, err := json.Marshal(map[string]any{
			"node": Node{Hostname: "tailgate", Port: 443},
			"upstreams": []map[string]string{
				{"name": "github", "transport": "http", "url": "http://127.0.0.1:9000/mcp"},
				{"name": "files", "transport": "http", "url": "http://127.0.0.1:9001/mcp"},
			},
			"policy": policy,
		})
		if err != nil {
			ht.Fatalf("encode config: %v", err)
		}

		want := true
		for _, rule := range policy {
			for _, m := range rule.Allow {
				want = want && (m.Subject != "" || m.Email != "")
			}
		}
		cfg, err := LoadReader(bytes.NewReader(raw))
		if (err == nil) != want {
			ht.Fatalf("LoadReader(%s) = %v, want loaded = %v", raw, err, want)
		}
		if err != nil {
			return
		}
		for _, rule := range cfg.Policy {
			for _, m := range rule.Allow {
				if m.Subject == "" && m.Email == "" {
					ht.Fatalf("LoadReader(%s) kept a condition naming no person: %+v", raw, m)
				}
			}
		}
	})
}
