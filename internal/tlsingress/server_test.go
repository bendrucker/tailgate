package tlsingress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testHost = "mcp.example.com"

// writeCert writes a self-signed certificate for testHost and its key, and
// returns the pool that trusts it.
func writeCert(t *testing.T, dir string, keyMode os.FileMode) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: testHost},
		DNSNames:     []string{testHost},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, keyMode); err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(parsed)
	return certFile, keyFile, pool
}

// serveTLS runs a Server over cert files on a loopback port, answering each
// request with the client address the ingress reported.
func serveTLS(t *testing.T, relays []netip.Prefix) (addr string, pool *x509.CertPool) {
	t.Helper()
	certFile, keyFile, pool := writeCert(t, t.TempDir(), 0o600)
	srv, err := New(Config{Listen: "127.0.0.1:0", Host: testHost, Port: 443, CertFile: certFile, KeyFile: keyFile, Relays: relays, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	handler := RequireHost(testHost, 443, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Context().Value(clientKey{}).(netip.Addr).String())
	}))
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			client, _, _ := srv.Addresses(c)
			return context.WithValue(ctx, clientKey{}, client)
		},
	}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() {
		server.Close()
		srv.Close()
	})
	return ln.Addr().String(), pool
}

type clientKey struct{}

// get sends a request for host over conn's TLS session and returns the status
// and body.
func get(t *testing.T, conn net.Conn, pool *x509.CertPool, host string) (int, string) {
	t.Helper()
	tc := tls.Client(conn, &tls.Config{ServerName: testHost, RootCAs: pool, NextProtos: []string{"http/1.1"}})
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	req.Close = true
	if err := req.Write(tc); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestServerServesTheConfiguredHostOnly(t *testing.T) {
	addr, pool := serveTLS(t, nil)
	for _, tc := range []struct {
		name string
		host string
		want int
	}{
		{name: "public host", host: testHost, want: http.StatusOK},
		{name: "public host with its default port", host: testHost + ":443", want: http.StatusOK},
		{name: "public host in another case", host: "MCP.Example.com", want: http.StatusOK},
		{name: "another host", host: "evil.example.com", want: http.StatusMisdirectedRequest},
		{name: "public host on another port", host: testHost + ":8443", want: http.StatusMisdirectedRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if status, body := get(t, conn, pool, tc.host); status != tc.want {
				t.Fatalf("GET with Host %q = %d: %s", tc.host, status, body)
			}
		})
	}
}

func TestServerReadsTheClientFromARelay(t *testing.T) {
	client := netip.MustParseAddrPort("203.0.113.9:51234")
	for _, tc := range []struct {
		name   string
		relays []netip.Prefix
		header []byte
		want   string
	}{
		{
			name:   "relay names the client",
			relays: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			header: encodeProxyHeader(client, netip.MustParseAddrPort("127.0.0.1:443"), []byte{0x04, 0x00, 0x01, 0x00}),
			want:   client.Addr().String(),
		},
		{
			name:   "relay health check",
			relays: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			header: append(append([]byte{}, proxySignature...), proxyVersion2|proxyLocal, 0x00, 0x00, 0x00),
			want:   "127.0.0.1",
		},
		{
			name: "not a relay",
			want: "127.0.0.1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool := serveTLS(t, tc.relays)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write(tc.header); err != nil {
				t.Fatal(err)
			}
			if status, body := get(t, conn, pool, testHost); status != http.StatusOK || body != tc.want {
				t.Fatalf("GET = %d %q, want client %q", status, body, tc.want)
			}
		})
	}
}

func TestServerClosesARelayConnectionWithoutAHeader(t *testing.T) {
	addr, _ := serveTLS(t, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("PROXY TCP4 203.0.113.9 127.0.0.1 51234 443\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("read %d bytes from a connection with a v1 header, want it closed", n)
	}
}

func TestNewRefusesAKeyReadableBeyondItsOwner(t *testing.T) {
	certFile, keyFile, _ := writeCert(t, t.TempDir(), 0o644)
	_, err := New(Config{Listen: "127.0.0.1:0", Host: testHost, Port: 443, CertFile: certFile, KeyFile: keyFile})
	if err == nil || !strings.Contains(err.Error(), "readable beyond its owner") {
		t.Fatalf("New with a 0644 key = %v, want a refusal", err)
	}
}

func TestCertFilesReloadWhenTheCertificateChanges(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := writeCert(t, dir, 0o600)
	certs, err := loadCertFiles(certFile, keyFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	first, _ := certs.get(nil)

	writeCert(t, dir, 0o600)
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(certFile, later, later); err != nil {
		t.Fatal(err)
	}
	certs.checked = time.Time{}
	second, _ := certs.get(nil)
	if bytes.Equal(first.Certificate[0], second.Certificate[0]) {
		t.Error("a changed certificate file was not read again")
	}

	if err := os.WriteFile(certFile, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	evenLater := later.Add(time.Minute)
	if err := os.Chtimes(certFile, evenLater, evenLater); err != nil {
		t.Fatal(err)
	}
	certs.checked = time.Time{}
	if third, _ := certs.get(nil); third != second {
		t.Error("a certificate file that does not load replaced the one in service")
	}
}
