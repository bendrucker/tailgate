package cimd

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrForbiddenAddress is returned by the egress guard when a client ID
// resolves to an address the fetcher will not dial.
var ErrForbiddenAddress = errors.New("cimd: address is not reachable for client metadata")

// dialTimeout bounds one connection attempt, so a client ID resolving to a
// black hole cannot hold an authorization request open.
const dialTimeout = 5 * time.Second

// maxResponseHeaderBytes bounds the headers an origin answers with, which a
// metadata document needs few of.
const maxResponseHeaderBytes = 32 << 10

// forbiddenPrefixes are the ranges the standard library's address predicates
// do not cover. Every tailnet peer, including tailgate's own node and any
// private service reachable through it, lives in one of the first two.
var forbiddenPrefixes = []netip.Prefix{
	// The carrier-grade NAT block Tailscale assigns node addresses from, and
	// its IPv6 ULA prefix.
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	// The RFC 1122 "this network" block, which Linux routes to the local host
	// for any address in it and not only 0.0.0.0.
	netip.MustParsePrefix("0.0.0.0/8"),

	// IPv6 ranges that carry an IPv4 address inside them. Where the host or
	// its network translates one, the packet lands on the embedded address,
	// which none of the IPv4 rules ever saw: NAT64 and its local-use prefix,
	// 6to4, Teredo, IPv4-compatible, and IPv4-translated.
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),

	// Special-purpose ranges no client publishes a document from, and which a
	// network may route somewhere internal: IPv6 site-local, discard,
	// documentation, benchmarking, ORCHIDv2, and SRv6 SIDs, then the IPv4
	// protocol-assignment, documentation, 6to4 relay, benchmarking, and
	// reserved blocks.
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// NewClient builds the client that fetches documents in production. Its
// transport dials only global unicast addresses, follows no redirects, sends
// nothing through a proxy, and bounds the whole exchange.
//
// The guard runs on the address a name resolved to, after DNS, so a name that
// resolves to a private address is refused at the same point as a literal one.
// Refusing redirects closes the other route to an internal target, and keeps
// the document at the URL the client_id names, which is what the draft binds
// it to.
func NewClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: dialTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrForbiddenAddress, err)
			}
			if !allowedAddr(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrForbiddenAddress, ap.Addr())
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: dialTimeout,
		// The default allows a megabyte of headers, read before the bound on
		// the document applies.
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		MaxIdleConns:           8,
		IdleConnTimeout:        time.Minute,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// allowedAddr reports whether the fetcher may dial addr. IPv4-mapped IPv6
// addresses are unmapped first so the IPv4 rules apply to them.
func allowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	switch {
	case !addr.IsValid(),
		!addr.IsGlobalUnicast(),
		addr.IsPrivate(),
		addr.IsLoopback(),
		addr.IsLinkLocalUnicast(),
		addr.IsUnspecified(),
		addr.IsMulticast(),
		addr.IsInterfaceLocalMulticast(),
		addr.IsLinkLocalMulticast():
		return false
	}
	for _, prefix := range forbiddenPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
