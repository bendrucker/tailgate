// Package tlsingress serves tailgate on a local port it terminates TLS on,
// behind a port forward or a TCP relay that passes TLS through. There is no
// tailnet here: every connection is a public one, and the client address
// comes from the socket or, from a listed relay, its PROXY protocol header.
package tlsingress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/bendrucker/tailgate/internal/config"
)

// Config configures a Server.
type Config struct {
	// Listen is the local address to bind.
	Listen string
	// Host and Port are the public origin's, which the certificate names.
	Host string
	Port int
	// CertFile and KeyFile are a PEM certificate chain and key. Without
	// them, the certificate comes from Let's Encrypt, cached in CacheDir.
	CertFile string
	KeyFile  string
	CacheDir string
	// ACMEEmail is the Let's Encrypt account contact, optional.
	ACMEEmail string
	// Relays send a PROXY protocol v2 header naming the client.
	Relays []netip.Prefix
	Logger *slog.Logger
}

// Server is tailgate's TLS ingress.
type Server struct {
	cfg    Config
	logger *slog.Logger
	tls    *tls.Config

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// New checks cfg and builds a Server. A certificate file that does not load
// fails here, at startup.
func New(cfg Config) (*Server, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{cfg: cfg, logger: logger}
	if cfg.CertFile != "" {
		certs, err := loadCertFiles(cfg.CertFile, cfg.KeyFile, logger)
		if err != nil {
			return nil, err
		}
		s.tls = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: certs.get,
		}
		return s, nil
	}
	if cfg.CacheDir == "" {
		return nil, errors.New("tlsingress: a Let's Encrypt certificate needs a cache directory")
	}
	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Host),
		Cache:      autocert.DirCache(cfg.CacheDir),
		Email:      cfg.ACMEEmail,
	}
	s.tls = manager.TLSConfig()
	s.tls.MinVersion = tls.VersionTLS12
	return s, nil
}

// Up reports the public host. There is nothing to join.
func (s *Server) Up(context.Context) (string, error) {
	return s.cfg.Host, nil
}

// Listen binds the local address and returns a listener that terminates TLS,
// reading each listed relay's PROXY protocol header first.
func (s *Server) Listen() (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.listener != nil {
		return nil, errors.New("tlsingress: already listening")
	}
	var lc net.ListenConfig
	inner, err := lc.Listen(context.Background(), "tcp", s.cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("tlsingress: listen on %s: %w", s.cfg.Listen, err)
	}
	if len(s.cfg.Relays) > 0 {
		inner = newRelayListener(inner, s.cfg.Relays, func(remote net.Addr, err error) {
			s.logger.Warn("closing a relay connection without a valid PROXY header", "relay", remote.String(), "err", err)
		})
	}
	s.listener = tls.NewListener(inner, s.tls)
	return s.listener, nil
}

// Addresses reports the client a connection came from: the address a relay
// named, or the socket's own. No connection here has a tailnet peer.
func (s *Server) Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if rc, ok := c.(*relayConn); ok {
		return rc.client.Addr(), netip.AddrPort{}, false
	}
	if ap, ok := addrPort(c.RemoteAddr()); ok {
		return ap.Addr(), netip.AddrPort{}, false
	}
	return netip.Addr{}, netip.AddrPort{}, false
}

// StopAccepting closes the listener, leaving accepted connections open.
func (s *Server) StopAccepting() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeListener()
}

// Close stops accepting. Accepted connections belong to the HTTP server.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.closeListener()
}

// closeListener runs under s.mu.
func (s *Server) closeListener() error {
	if s.listener == nil {
		return nil
	}
	err := s.listener.Close()
	s.listener = nil
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// RequireHost answers 421 to a request whose Host is not the public origin's.
// Every URI tailgate issues names that host, so a request for another one
// came through something forwarding a Host it should not.
func RequireHost(host string, port int, next http.Handler) http.Handler {
	want := strings.ToLower(host)
	if port != 443 {
		want = net.JoinHostPort(want, strconv.Itoa(port))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requestHost(r.Host, port) != want {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requestHost normalizes a Host header for comparison: lowercased, without a
// trailing dot, and without the port when it is the default the public
// origin omits.
func requestHost(raw string, port int) string {
	host, p, err := net.SplitHostPort(strings.ToLower(raw))
	if err != nil {
		host, p = strings.ToLower(raw), ""
	}
	host = strings.TrimSuffix(host, ".")
	if p == "" || (port == 443 && p == "443") {
		return host
	}
	return net.JoinHostPort(host, p)
}

// certFiles serves a certificate read from files, read again when the
// certificate file changes, so a renewal by certbot or Caddy takes effect
// without a restart.
type certFiles struct {
	certFile, keyFile string
	logger            *slog.Logger

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

// certCheckInterval bounds how often a handshake looks at the file.
const certCheckInterval = time.Minute

func loadCertFiles(certFile, keyFile string, logger *slog.Logger) (*certFiles, error) {
	c := &certFiles{certFile: certFile, keyFile: keyFile, logger: logger}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

// load reads the pair, refusing a key file readable beyond its owner.
func (c *certFiles) load() error {
	info, err := os.Stat(c.certFile)
	if err != nil {
		return fmt.Errorf("tlsingress: %w", err)
	}
	keyInfo, err := os.Stat(c.keyFile)
	if err != nil {
		return fmt.Errorf("tlsingress: %w", err)
	}
	if err := config.OwnerOnly(c.keyFile, keyInfo, "the TLS private key"); err != nil {
		return fmt.Errorf("tlsingress: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return fmt.Errorf("tlsingress: load certificate: %w", err)
	}
	c.cert, c.modTime = &cert, info.ModTime()
	return nil
}

func (c *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := time.Now(); now.Sub(c.checked) >= certCheckInterval {
		c.checked = now
		if info, err := os.Stat(c.certFile); err == nil && !info.ModTime().Equal(c.modTime) {
			previous, modTime := c.cert, c.modTime
			if err := c.load(); err != nil {
				c.logger.Error("keeping the previous certificate, since the changed files do not load", "err", err)
				c.cert, c.modTime = previous, modTime
			} else {
				c.logger.Info("certificate reloaded", "path", c.certFile)
			}
		}
	}
	return c.cert, nil
}
