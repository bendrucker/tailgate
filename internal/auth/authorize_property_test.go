package auth

import (
	"bytes"
	"encoding/json"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/bendrucker/tailgate/internal/config"
)

// Under any policy that loads, a person no condition names is denied even
// when every claim on their token is one a condition asks for, and the person
// a condition names is allowed when their claims fit it.
func TestLoadedPolicyAllowsOnlyThePeopleItNames(t *testing.T) {
	matches := hegel.Composite(func(tc hegel.TestCase) config.Match {
		m := config.Match{
			Subject: hegel.Draw(tc, hegel.FromRegex(`([1-9][0-9]{0,6})?`, true)),
			Email:   hegel.Draw(tc, hegel.FromRegex(`([a-z]{1,6}@example\.com)?`, true)),
		}
		for _, claim := range config.MatchClaims {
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
		allow := hegel.Draw(ht, hegel.Lists(matches).MinSize(1).MaxSize(4))
		raw, err := json.Marshal(map[string]any{
			"node":      config.Node{Hostname: "tailgate", Port: 443},
			"upstreams": []map[string]string{{"name": "github", "transport": "http", "url": "http://127.0.0.1:9000/mcp"}},
			"policy":    []config.Rule{{Upstream: "github", Allow: allow}},
		})
		if err != nil {
			ht.Fatalf("encode config: %v", err)
		}
		cfg, err := config.LoadReader(bytes.NewReader(raw))
		if err != nil {
			return
		}
		authorizer := NewAuthorizer(cfg.Policy)

		chosen := hegel.Draw(ht, hegel.SampledFrom(allow))
		claims := map[string]any{}
		for name, value := range chosen.Claim {
			claims[name] = value
		}
		// The stranger's sub and email are spelled as no generated one is.
		stranger := Identity{Subject: "stranger", Email: "stranger@elsewhere.example", Claims: claims}
		if decision := authorizer.Authorize(stranger, "github"); decision.Allow {
			ht.Fatalf("policy %s allowed %+v by %s", raw, stranger, decision.Rule)
		}

		named := Identity{Subject: chosen.Subject, Email: chosen.Email, Claims: claims}
		if named.Subject == "" {
			named.Subject = "unlisted"
		}
		if decision := authorizer.Authorize(named, "github"); !decision.Allow {
			ht.Fatalf("policy %s denied %+v, whom %+v names: %s", raw, named, chosen, decision.Reason)
		}
	})
}
