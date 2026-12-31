package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseIngress(t *testing.T) {
	funnel := Node{Hostname: "tailgate", Port: 443, StateDir: "/var/lib/tailgate"}
	bare := Node{StateDir: "/var/lib/tailgate"}
	passkey := Consent{Identity: IdentityPasskey, People: []Person{{ID: "you", Email: "you@example.com"}}}
	tlsIngress := Ingress{Mode: IngressTLS, PublicURL: "https://mcp.example.com", Listen: ":443"}
	with := func(edit func(*Ingress)) Ingress {
		i := tlsIngress
		edit(&i)
		return i
	}
	for _, tc := range []struct {
		name    string
		node    Node
		ingress Ingress
		consent Consent
		want    string
	}{
		{name: "funnel by default", node: funnel},
		{name: "funnel with its public url", node: funnel, ingress: Ingress{PublicURL: "https://tailgate.example.ts.net"}},
		{name: "funnel with a public url on another port", node: funnel, ingress: Ingress{PublicURL: "https://tailgate.example.ts.net:8443"}, want: "node.port 443"},
		{name: "funnel with a tls setting", node: funnel, ingress: Ingress{Listen: ":443"}, want: "ingress.listen applies only"},
		{name: "funnel without a hostname", node: bare, want: "node.hostname"},
		{name: "an unknown mode", node: funnel, ingress: Ingress{Mode: "http"}, want: "not one of"},
		{name: "tls with an acme certificate", node: bare, ingress: tlsIngress, consent: passkey},
		{name: "tls with cert files and relays", node: bare, ingress: with(func(i *Ingress) {
			i.CertFile, i.KeyFile = "/etc/tailgate/cert.pem", "/etc/tailgate/key.pem"
			i.ProxyProtocol = []string{"203.0.113.4", "2001:db8::/32"}
		}), consent: passkey},
		{name: "tls under the tailnet profile", node: bare, ingress: tlsIngress, want: "needs consent.identity"},
		{name: "tls with a tailnet hostname", node: funnel, ingress: tlsIngress, consent: passkey, want: "does not join"},
		{name: "tls without a public url", node: bare, ingress: with(func(i *Ingress) { i.PublicURL = "" }), consent: passkey, want: "needs ingress.public_url"},
		{name: "tls with an http public url", node: bare, ingress: with(func(i *Ingress) { i.PublicURL = "http://mcp.example.com" }), consent: passkey, want: "must be https"},
		{name: "tls with a public url path", node: bare, ingress: with(func(i *Ingress) { i.PublicURL = "https://mcp.example.com/tailgate" }), consent: passkey, want: "no path"},
		{name: "tls with public url credentials", node: bare, ingress: with(func(i *Ingress) { i.PublicURL = "https://user@mcp.example.com" }), consent: passkey, want: "must be an origin"},
		{name: "tls with a public url port out of range", node: bare, ingress: with(func(i *Ingress) { i.PublicURL = "https://mcp.example.com:70000" }), consent: passkey, want: "invalid port"},
		{name: "tls without a listen address", node: bare, ingress: with(func(i *Ingress) { i.Listen = "" }), consent: passkey, want: "ingress.listen"},
		{name: "tls with a cert and no key", node: bare, ingress: with(func(i *Ingress) { i.CertFile = "/etc/tailgate/cert.pem" }), consent: passkey, want: "go together"},
		{name: "tls with cert files and an acme email", node: bare, ingress: with(func(i *Ingress) {
			i.CertFile, i.KeyFile, i.ACMEEmail = "/etc/tailgate/cert.pem", "/etc/tailgate/key.pem", "you@example.com"
		}), consent: passkey, want: "acme_email"},
		{name: "tls with a relay that is no address", node: bare, ingress: with(func(i *Ingress) { i.ProxyProtocol = []string{"relay.example.com"} }), consent: passkey, want: "neither an address nor a prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := document{Node: tc.node, Ingress: tc.ingress, Consent: tc.consent}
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

func TestIngressPublicAndRelays(t *testing.T) {
	i := Ingress{PublicURL: "https://MCP.example.com:8443/", ProxyProtocol: []string{"203.0.113.4", "::ffff:198.51.100.7", "2001:db8::1/32"}}
	host, port, ok := i.Public()
	if !ok || host != "mcp.example.com" || port != 8443 {
		t.Errorf("Public() = %q, %d, %v", host, port, ok)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.4/32"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if got := i.Relays(); !slices.Equal(got, want) {
		t.Errorf("Relays() = %v, want %v", got, want)
	}
}
