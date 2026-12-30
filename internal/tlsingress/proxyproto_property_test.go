package tlsingress

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"
)

// encodeProxyHeader writes the v2 header a relay sends for a TCP client, with
// tlvs after the address block.
func encodeProxyHeader(client, server netip.AddrPort, tlvs []byte) []byte {
	var block []byte
	family := byte(proxyStreamTCP4)
	if client.Addr().Is4() {
		block = append(append(block, client.Addr().AsSlice()...), server.Addr().AsSlice()...)
	} else {
		family = proxyStreamTCP6
		c16, s16 := client.Addr().As16(), server.Addr().As16()
		block = append(append(block, c16[:]...), s16[:]...)
	}
	block = binary.BigEndian.AppendUint16(block, client.Port())
	block = binary.BigEndian.AppendUint16(block, server.Port())
	block = append(block, tlvs...)

	out := append([]byte{}, proxySignature...)
	out = append(out, proxyVersion2|proxyCommand, family)
	out = binary.BigEndian.AppendUint16(out, uint16(len(block)))
	return append(out, block...)
}

func drawAddrPort(ht *hegel.T, v6 bool) netip.AddrPort {
	n := 4
	if v6 {
		n = 16
	}
	raw := hegel.Draw(ht, hegel.Binary(n, n))
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr, uint16(hegel.Draw(ht, hegel.Integers(0, 65535))))
}

// Whatever client a relay names, the header round-trips to that client, and
// the bytes after it are left for TLS.
func TestProxyHeaderRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		v6 := hegel.Draw(ht, hegel.Booleans())
		client, server := drawAddrPort(ht, v6), drawAddrPort(ht, v6)
		tlvs := hegel.Draw(ht, hegel.Binary(0, 64))
		rest := hegel.Draw(ht, hegel.Binary(0, 32))

		r := bytes.NewReader(append(encodeProxyHeader(client, server, tlvs), rest...))
		got, named, err := readProxyHeader(r)
		if err != nil || !named {
			ht.Fatalf("readProxyHeader = %v, %v, %v", got, named, err)
		}
		want := netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
		if got != want {
			ht.Fatalf("client = %v, want %v", got, want)
		}
		if left := r.Len(); left != len(rest) {
			ht.Fatalf("%d bytes left after the header, want %d", left, len(rest))
		}
	})
}

// A valid header with one byte of its fixed part changed, or cut short, is
// refused rather than read as some other client.
func TestProxyHeaderRefusesATwist(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		v6 := hegel.Draw(ht, hegel.Booleans())
		header := encodeProxyHeader(drawAddrPort(ht, v6), drawAddrPort(ht, v6), nil)
		switch hegel.Draw(ht, hegel.SampledFrom([]string{"signature", "version", "family", "truncated"})) {
		case "signature":
			at := hegel.Draw(ht, hegel.Integers(0, len(proxySignature)-1))
			header[at] ^= byte(hegel.Draw(ht, hegel.Integers(1, 255)))
		case "version":
			header[12] = byte(hegel.Draw(ht, hegel.Integers(0, 15)))<<4 | proxyCommand
			if header[12]&0xF0 == proxyVersion2 {
				header[12] = 0x10 | proxyCommand
			}
		case "family":
			header[13] = byte(hegel.Draw(ht, hegel.SampledFrom([]int{0x00, 0x12, 0x22, 0x31, 0x32})))
		case "truncated":
			header = header[:hegel.Draw(ht, hegel.Integers(0, len(header)-1))]
		}
		if client, named, err := readProxyHeader(bytes.NewReader(header)); err == nil {
			ht.Fatalf("readProxyHeader(% x) = %v, %v, want an error", header, client, named)
		}
	})
}
