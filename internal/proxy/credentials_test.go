package proxy

import (
	"net/http"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestStripCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header http.Header
		want   http.Header
	}{
		{
			name:   "removes the bearer token",
			header: http.Header{"Authorization": {"Bearer opaque-token"}},
			want:   http.Header{},
		},
		{
			name:   "removes proxy credentials",
			header: http.Header{"Proxy-Authorization": {"Basic Zm9vOmJhcg=="}},
			want:   http.Header{},
		},
		{
			name: "removes every forwarding header",
			header: http.Header{
				"Forwarded":         {"for=203.0.113.9"},
				"X-Forwarded-For":   {"203.0.113.9"},
				"X-Forwarded-Host":  {"evil.example.com"},
				"X-Forwarded-Proto": {"http"},
				"X-Forwarded-Port":  {"8443"},
				"X-Forwarded-Ssl":   {"off"},
			},
			want: http.Header{},
		},
		{
			name:   "removes a spoofed identity header whatever its case",
			header: http.Header{"x-TAILGATE-subject": {"999"}},
			want:   http.Header{},
		},
		{
			name: "removes a name spelled with underscores",
			header: http.Header{
				"X_Real_IP":           {"203.0.113.9"},
				"Proxy_Authorization": {"Basic Zm9vOmJhcg=="},
				"X_Original_URL":      {"/admin"},
				"X_Rewrite_URL":       {"/admin"},
				"X_Forwarded_For":     {"203.0.113.9"},
				"X_Tailgate_Subject":  {"999"},
			},
			want: http.Header{},
		},
		{
			name: "removes a key that is not canonical",
			header: http.Header{
				"authorization": {"Bearer opaque-token"},
				"COOKIE":        {"session=1"},
				"x-real-ip":     {"203.0.113.9"},
			},
			want: http.Header{},
		},
		{
			name: "removes what another authenticating proxy would assert",
			header: http.Header{
				"Tailscale-User-Login":            {"admin@example.com"},
				"Tailscale-User-Name":             {"Admin"},
				"Tailscale-User-Profile-Pic":      {"https://example.com/a.png"},
				"Tailscale-Headers-Info":          {"https://tailscale.com/s/serve-headers"},
				"Remote-User":                     {"admin"},
				"X-Remote-User":                   {"admin"},
				"X-Remote-Email":                  {"admin@example.com"},
				"X-Remote-Groups":                 {"admins"},
				"X-Auth-Request-Email":            {"admin@example.com"},
				"X-Authenticated-User":            {"admin"},
				"X-Webauth-User":                  {"admin"},
				"X-Goog-Authenticated-User-Email": {"accounts.google.com:admin@example.com"},
				"X-Amzn-Oidc-Identity":            {"admin"},
				"X-Ms-Client-Principal":           {"e30="},
				"X-Ms-Client-Principal-Name":      {"admin@example.com"},
			},
			want: http.Header{},
		},
		{
			name: "removes every client address header",
			header: http.Header{
				"X-Forwarded":         {"203.0.113.9"},
				"X-Client-Ip":         {"203.0.113.9"},
				"True-Client-Ip":      {"203.0.113.9"},
				"Cf-Connecting-Ip":    {"203.0.113.9"},
				"X-Cluster-Client-Ip": {"203.0.113.9"},
			},
			want: http.Header{},
		},
		{
			name: "keeps protocol headers the upstream needs",
			header: http.Header{
				"Mcp-Session-Id":       {"abc"},
				"Mcp-Protocol-Version": {"2025-11-25"},
				"Mcp-Method":           {"tools/call"},
				"Mcp-Name":             {"search"},
				"Mcp-Param-Region":     {"us-west1"},
				"Origin":               {"https://client.example.com"},
				"Accept":               {"application/json, text/event-stream"},
				"User-Agent":           {"client/1.0"},
				"Content-Type":         {"application/json"},
				"Authorization":        {"Bearer opaque-token"},
			},
			want: http.Header{
				"Mcp-Session-Id":       {"abc"},
				"Mcp-Protocol-Version": {"2025-11-25"},
				"Mcp-Method":           {"tools/call"},
				"Mcp-Name":             {"search"},
				"Mcp-Param-Region":     {"us-west1"},
				"Origin":               {"https://client.example.com"},
				"Accept":               {"application/json, text/event-stream"},
				"User-Agent":           {"client/1.0"},
				"Content-Type":         {"application/json"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			StripCredentials(tc.header)
			if diff := cmp.Diff(tc.want, tc.header); diff != "" {
				t.Errorf("stripped header mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
