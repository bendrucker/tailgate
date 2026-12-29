package tsnetserver

import (
	"crypto/tls"
	"net"
	"net/netip"

	"tailscale.com/ipn"
)

// Addresses reports where a connection accepted by the Funnel listener came
// from: the client address its requests are attributed to, and the tailnet
// peer WhoIs can resolve, which a Funnel connection never has.
func (s *Server) Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool) {
	peer, hasPeer = peerAddr(c)
	return clientAddr(c), peer, hasPeer
}

// unwrap strips the TLS layer the Funnel listener adds so the connection
// underneath can be inspected.
func unwrap(c net.Conn) net.Conn {
	if tc, ok := c.(*tls.Conn); ok {
		return tc.NetConn()
	}
	return c
}

// clientAddr recovers the address the request originated from. Over Funnel the
// connection's RemoteAddr is the relaying tailnet node, and the client's own
// address is carried on the [ipn.FunnelConn] the TLS listener wraps. An address
// that cannot be recovered comes back as the zero Addr.
func clientAddr(c net.Conn) netip.Addr {
	c = unwrap(c)
	if fc, ok := c.(*ipn.FunnelConn); ok {
		return fc.Src.Addr()
	}
	if ap, ok := remoteAddrPort(c); ok {
		return ap.Addr()
	}
	return netip.Addr{}
}

// peerAddr recovers the tailnet address a direct connection came from, which
// WhoIs can resolve to a person. A Funnel connection yields nothing: its
// RemoteAddr is the Tailscale ingress relay, itself a tailnet peer, and
// resolving it would name the relay as the person authorizing a client.
func peerAddr(c net.Conn) (netip.AddrPort, bool) {
	c = unwrap(c)
	if _, ok := c.(*ipn.FunnelConn); ok {
		return netip.AddrPort{}, false
	}
	return remoteAddrPort(c)
}

// remoteAddrPort parses the connection's remote address. A connection may
// have none: tsnet's netstack returns a nil net.Addr once the peer has reset
// the connection, which a tailnet peer can arrange between its handshake and
// the accept.
func remoteAddrPort(c net.Conn) (netip.AddrPort, bool) {
	if c == nil {
		return netip.AddrPort{}, false
	}
	remote := c.RemoteAddr()
	if remote == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil || !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return ap, true
}
