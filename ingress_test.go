package main

import (
	"testing"

	"github.com/bendrucker/tailgate/internal/config"
)

func TestFunnelOffline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		node    config.Node
		public  string
		want    origin
		wantErr bool
	}{
		{
			name: "hostname only uses a placeholder tailnet",
			node: config.Node{Hostname: "gate", Port: 443},
			want: origin{host: "gate." + placeholderTailnet, port: 443},
		},
		{
			name: "configured tailnet names the node",
			node: config.Node{Hostname: "gate", Tailnet: "example.ts.net", Port: 8443},
			want: origin{host: "gate.example.ts.net", port: 8443},
		},
		{
			name:   "public url without a tailnet",
			node:   config.Node{Hostname: "gate", Port: 443},
			public: "https://gate.example.ts.net",
			want:   origin{host: "gate.example.ts.net", port: 443},
		},
		{
			name:    "public url naming another host than the node",
			node:    config.Node{Hostname: "gate", Tailnet: "example.ts.net", Port: 443},
			public:  "https://other.example.ts.net",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := funnel{node: tc.node, public: config.Ingress{PublicURL: tc.public}}
			got, err := f.Offline()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Offline error = %v, want error %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Offline = %+v, want %+v", got, tc.want)
			}
		})
	}
}
