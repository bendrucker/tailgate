package cimd

import (
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"
)

// offLimits is every range the fetcher must never dial, written out here
// rather than read from the guard, so a range dropped from the guard fails.
var offLimits = prefixes(
	// This host and this network.
	"0.0.0.0/8", "127.0.0.0/8", "::1/128", "::/128",
	// Private, shared, and tailnet space.
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fec0::/10",
	// Link-local and multicast.
	"169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8",
	// IPv6 that embeds an IPv4 address.
	"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96", "::ffff:0:0:0/96",
	// Special-purpose and reserved.
	"100::/64", "2001:db8::/32", "3fff::/20", "2001:2::/48", "2001:20::/28", "5f00::/16",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
)

func prefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}

// within draws an address in prefix: the prefix's own bits, then random ones.
func within(tc hegel.TestCase, prefix netip.Prefix) netip.Addr {
	base := prefix.Addr().AsSlice()
	fill := hegel.Draw(tc, hegel.Binary(len(base), len(base)))
	for i := range base {
		keep := byte(0)
		switch bits := prefix.Bits() - 8*i; {
		case bits >= 8:
			keep = 0xff
		case bits > 0:
			keep = ^byte(0xff >> bits)
		}
		base[i] = base[i]&keep | fill[i]&^keep
	}
	addr, _ := netip.AddrFromSlice(base)
	return addr
}

func TestAllowedAddrRefusesEveryOffLimitsRange(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		prefix := hegel.Draw(ht, hegel.SampledFrom(offLimits))
		addr := within(ht, prefix)
		if !prefix.Contains(addr) {
			ht.Fatalf("drew %s outside %s", addr, prefix)
		}
		if allowedAddr(addr) {
			ht.Fatalf("allowedAddr(%s) allows an address in %s", addr, prefix)
		}
		if addr.Is4() {
			mapped := netip.AddrFrom16(addr.As16())
			if allowedAddr(mapped) {
				ht.Fatalf("allowedAddr(%s) allows the IPv4-mapped form of an address in %s", mapped, prefix)
			}
		}
	})
}

func TestAllowedAddrAllowsNothingOffLimits(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		addr := hegel.Draw(ht, hegel.IPAddresses())
		if !allowedAddr(addr) {
			return
		}
		plain := addr.Unmap()
		for _, prefix := range offLimits {
			if prefix.Contains(plain) {
				ht.Fatalf("allowedAddr(%s) allows an address in %s", addr, prefix)
			}
		}
		if !plain.IsGlobalUnicast() {
			ht.Fatalf("allowedAddr(%s) allows an address that is not global unicast", addr)
		}
	})
}
