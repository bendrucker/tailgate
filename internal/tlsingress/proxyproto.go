package tlsingress

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// PROXY protocol v2, as HAProxy's proxy-protocol.txt defines it. A relay
// that passes TLS through sends this binary header before the client's first
// byte, naming the client the relay accepted. Only the address block is read:
// TLVs are skipped, and v1's text form is refused.

// proxySignature opens every v2 header.
var proxySignature = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	proxyHeaderLen = 16
	// maxProxyPayload bounds the address block and TLVs. The largest address
	// block is 216 bytes, for AF_UNIX, and relays add a few TLVs.
	maxProxyPayload = 1024

	proxyVersion2 = 0x20
	proxyLocal    = 0x00
	proxyCommand  = 0x01

	proxyStreamTCP4 = 0x11
	proxyStreamTCP6 = 0x21
)

// errProxyHeader is a header that does not parse as PROXY protocol v2.
var errProxyHeader = errors.New("tlsingress: malformed PROXY protocol v2 header")

// readProxyHeader reads one v2 header from r and returns the client address
// it names. ok is false for a LOCAL header, which a relay sends for its own
// health checks, and the caller then uses the connection's own address.
func readProxyHeader(r io.Reader) (client netip.AddrPort, ok bool, err error) {
	var header [proxyHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("%w: %w", errProxyHeader, err)
	}
	if !bytes.Equal(header[:12], proxySignature) {
		return netip.AddrPort{}, false, fmt.Errorf("%w: no v2 signature", errProxyHeader)
	}
	if header[12]&0xF0 != proxyVersion2 {
		return netip.AddrPort{}, false, fmt.Errorf("%w: version %#x", errProxyHeader, header[12]>>4)
	}
	command := header[12] & 0x0F
	family := header[13]
	length := int(binary.BigEndian.Uint16(header[14:16]))
	if length > maxProxyPayload {
		return netip.AddrPort{}, false, fmt.Errorf("%w: %d-byte payload", errProxyHeader, length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("%w: %w", errProxyHeader, err)
	}

	switch command {
	case proxyLocal:
		return netip.AddrPort{}, false, nil
	case proxyCommand:
	default:
		return netip.AddrPort{}, false, fmt.Errorf("%w: command %#x", errProxyHeader, command)
	}
	switch family {
	case proxyStreamTCP4:
		if length < 12 {
			return netip.AddrPort{}, false, fmt.Errorf("%w: short IPv4 address block", errProxyHeader)
		}
		addr := netip.AddrFrom4([4]byte(payload[0:4]))
		return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(payload[8:10])), true, nil
	case proxyStreamTCP6:
		if length < 36 {
			return netip.AddrPort{}, false, fmt.Errorf("%w: short IPv6 address block", errProxyHeader)
		}
		addr := netip.AddrFrom16([16]byte(payload[0:16])).Unmap()
		return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(payload[32:34])), true, nil
	default:
		return netip.AddrPort{}, false, fmt.Errorf("%w: address family %#x is not TCP", errProxyHeader, family)
	}
}
