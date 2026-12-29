package tsnetserver

import (
	"crypto/tls"
	"net"
	"net/netip"
	"testing"

	"tailscale.com/ipn"
)

// remoteAddrConn is a connection that reports an address of the test's
// choosing, standing in for a direct connection that never came over Funnel.
type remoteAddrConn struct {
	net.Conn

	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

// Funnel replaces the connection's RemoteAddr with the relaying tailnet node,
// so an address read from there would charge every internet client to one
// bucket. The client's own address rides on the FunnelConn the TLS listener
// wraps.
func TestClientAddr(t *testing.T) {
	funnelSrc := netip.MustParseAddrPort("203.0.113.7:44321")
	relay := &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 41641}

	for _, tc := range []struct {
		name string
		conn func(net.Conn) net.Conn
		want netip.Addr
	}{
		{
			name: "funnel connection behind tls",
			conn: func(c net.Conn) net.Conn {
				funnel := &ipn.FunnelConn{Conn: &remoteAddrConn{Conn: c, remote: relay}, Src: funnelSrc}
				return tls.Server(funnel, &tls.Config{})
			},
			want: funnelSrc.Addr(),
		},
		{
			name: "bare funnel connection",
			conn: func(c net.Conn) net.Conn {
				return &ipn.FunnelConn{Conn: &remoteAddrConn{Conn: c, remote: relay}, Src: funnelSrc}
			},
			want: funnelSrc.Addr(),
		},
		{
			name: "direct connection",
			conn: func(c net.Conn) net.Conn {
				return &remoteAddrConn{Conn: c, remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 5555}}
			},
			want: netip.MustParseAddr("198.51.100.9"),
		},
		{
			name: "connection with an unparseable address",
			conn: func(c net.Conn) net.Conn { return c },
			want: netip.Addr{},
		},
		{
			name: "connection reset before it was accepted",
			conn: func(c net.Conn) net.Conn { return &remoteAddrConn{Conn: c} },
			want: netip.Addr{},
		},
		{
			name: "reset connection behind tls",
			conn: func(c net.Conn) net.Conn { return tls.Server(&remoteAddrConn{Conn: c}, &tls.Config{}) },
			want: netip.Addr{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			t.Cleanup(func() {
				local.Close()
				remote.Close()
			})
			if got := clientAddr(tc.conn(local)); got != tc.want {
				t.Errorf("clientAddr = %v, want %v", got, tc.want)
			}
		})
	}
}

// A Funnel connection's own RemoteAddr is the Tailscale ingress relay, itself
// a tailnet peer. Resolving it with WhoIs would name the relay as the person
// authorizing a client, so a Funnel connection must yield no peer address at
// all, whatever tailnet address it reports.
func TestPeerAddr(t *testing.T) {
	relay := &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 41641}
	peer := netip.MustParseAddrPort("100.101.102.103:52000")

	for _, tc := range []struct {
		name string
		conn func(net.Conn) net.Conn
		want netip.AddrPort
		ok   bool
	}{
		{
			name: "funnel connection behind tls",
			conn: func(c net.Conn) net.Conn {
				funnel := &ipn.FunnelConn{Conn: &remoteAddrConn{Conn: c, remote: relay}, Src: netip.MustParseAddrPort("203.0.113.7:44321")}
				return tls.Server(funnel, &tls.Config{})
			},
		},
		{
			name: "bare funnel connection",
			conn: func(c net.Conn) net.Conn {
				return &ipn.FunnelConn{Conn: &remoteAddrConn{Conn: c, remote: relay}, Src: netip.MustParseAddrPort("203.0.113.7:44321")}
			},
		},
		{
			name: "funnel connection whose source looks like a tailnet address",
			conn: func(c net.Conn) net.Conn {
				return &ipn.FunnelConn{Conn: &remoteAddrConn{Conn: c, remote: relay}, Src: peer}
			},
		},
		{
			name: "direct tailnet connection behind tls",
			conn: func(c net.Conn) net.Conn {
				return tls.Server(&remoteAddrConn{Conn: c, remote: net.TCPAddrFromAddrPort(peer)}, &tls.Config{})
			},
			want: peer,
			ok:   true,
		},
		{
			name: "bare direct connection",
			conn: func(c net.Conn) net.Conn {
				return &remoteAddrConn{Conn: c, remote: net.TCPAddrFromAddrPort(peer)}
			},
			want: peer,
			ok:   true,
		},
		{
			name: "connection with an unparseable address",
			conn: func(c net.Conn) net.Conn { return c },
		},
		{
			name: "connection reset before it was accepted",
			conn: func(c net.Conn) net.Conn { return &remoteAddrConn{Conn: c} },
		},
		{
			name: "reset connection behind tls",
			conn: func(c net.Conn) net.Conn { return tls.Server(&remoteAddrConn{Conn: c}, &tls.Config{}) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			t.Cleanup(func() {
				local.Close()
				remote.Close()
			})
			got, ok := peerAddr(tc.conn(local))
			if ok != tc.ok || got != tc.want {
				t.Errorf("peerAddr = %v, %v, want %v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}
