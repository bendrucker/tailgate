// Package tsnetserver runs tailgate's embedded Tailscale node and Funnel
// listener.
//
// tailgate joins the tailnet as its own node through tsnet and serves Funnel
// itself, so it never depends on a host tailscaled. Nothing here may be
// rewritten to call out to one.
//
// A Server owns the node's lifecycle in the order shutdown requires: Up joins
// the tailnet and yields the FQDN every canonical resource URL is built from,
// Listen exposes the node on the public internet, and shutdown runs
// StopAccepting, then the caller's transport drain, then Close. A Server is
// both the ingress tailgate listens on and the identity source the
// authorization server resolves people with, and callers take each role as a
// separate interface.
package tsnetserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/bendrucker/tailgate/internal/config"
)

// ErrClosed is returned by operations attempted after Close.
var ErrClosed = errors.New("tsnetserver: server closed")

// tsnetServer is the part of tsnet.Server this package drives. Joining a
// tailnet needs a control server, so the interface exists to let tests
// exercise the lifecycle around tsnet without one.
type tsnetServer interface {
	Up(ctx context.Context) (*ipnstate.Status, error)
	ListenFunnel(network, addr string, opts ...tsnet.FunnelOption) (net.Listener, error)
	ListenTLS(network, addr string) (net.Listener, error)
	LocalClient() (*local.Client, error)
	Close() error
}

// Config describes the embedded node and its public listener.
type Config struct {
	// Hostname is the name the node presents to the control server, and the
	// first label of the tailnet FQDN.
	Hostname string
	// StateDir holds the node's persistent state, including its machine key.
	StateDir string
	// Port is the port the Funnel listener serves, which config.FunnelPort
	// constrains.
	Port int
	// Tags are the ACL tags the node advertises on join. The control server
	// decides whether the node may adopt them.
	Tags []string
	// Logger, when set, receives tsnet's user-facing messages, which include
	// the interactive login URL printed on an unauthenticated first join.
	Logger *slog.Logger
	// OpenLoginURL hands that login URL to the platform's default URL handler
	// so an interactive first join does not require copying it out of the log.
	// It is off by default because tailgate's deployment target is launchd,
	// where no browser is watching and no one is there to complete the join.
	OpenLoginURL bool
}

// Server is tailgate's embedded Tailscale node.
type Server struct {
	node tsnetServer
	addr string

	mu       sync.Mutex
	fqdn     string
	listener net.Listener
	stopped  bool
	closed   bool
}

// New configures a node from cfg without contacting the control server. The
// port and the state directory are checked before anything is built from
// them, since each describes a node that would join and then be unusable.
func New(cfg Config) (*Server, error) {
	if cfg.Hostname == "" {
		return nil, errors.New("tsnetserver: hostname is required")
	}
	if err := config.FunnelPort(cfg.Port); err != nil {
		return nil, fmt.Errorf("tsnetserver: %w", err)
	}
	if err := ownerOnlyStateDir(cfg.StateDir); err != nil {
		return nil, err
	}

	srv := &tsnet.Server{
		Hostname:      cfg.Hostname,
		Dir:           cfg.StateDir,
		AdvertiseTags: cfg.Tags,
	}
	if cfg.Logger != nil {
		// TAILGATE_TSNET_DEBUG surfaces tsnet's internal tailscaled logs,
		// which otherwise go only to logtail. The funnel ingress wiring is
		// only observable there.
		if os.Getenv("TAILGATE_TSNET_DEBUG") != "" {
			srv.Logf = func(format string, args ...any) {
				cfg.Logger.Info("tsnet: " + fmt.Sprintf(format, args...))
			}
		}
		srv.UserLogf = func(format string, args ...any) {
			cfg.Logger.Info(fmt.Sprintf(format, args...))
		}
		if cfg.OpenLoginURL {
			srv.UserLogf = (&opener{open: openURL, logger: cfg.Logger}).userLogf(srv.UserLogf)
		}
	}
	return newServer(srv, cfg.Port), nil
}

// ownerOnlyStateDir refuses a state directory readable beyond its owner. It
// holds tailscaled.state, which carries the node key that replaces the auth key
// after the first join and is what lets anything holding it be tailgate on the
// tailnet for as long as the node lives.
//
// tsnet creates the directory 0700, but the create is MkdirAll, which leaves an
// existing directory at whatever mode it already had. A path pre-created by an
// installer, a package, or a shell without a umask is therefore never narrowed,
// and nothing downstream looks again.
//
// A path that does not exist yet is left alone, since that is the case tsnet's
// own 0700 create covers. An unset path is tsnet's to choose, and it chooses a
// fresh subdirectory of the user config directory, created the same way.
func ownerOnlyStateDir(dir string) error {
	if dir == "" {
		return nil
	}
	info, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tsnetserver: stat state dir %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("tsnetserver: state dir %s is not a directory", dir)
	}
	if err := config.OwnerOnly("state dir "+dir, info, "the node key"); err != nil {
		return fmt.Errorf("tsnetserver: %w", err)
	}
	return nil
}

func newServer(n tsnetServer, port int) *Server {
	return &Server{node: n, addr: net.JoinHostPort("", strconv.Itoa(port))}
}

// Up joins the tailnet and reports the node's FQDN, blocking until the node is
// up or ctx expires. The name is unknowable before the join, so everything
// derived from it, including the canonical resource URLs, must be built after
// this call. The returned name may carry a trailing dot, which resource.NewURLs
// strips. Repeat calls return the joined name without re-contacting control.
func (s *Server) Up(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", ErrClosed
	}
	if s.fqdn != "" {
		fqdn := s.fqdn
		s.mu.Unlock()
		return fqdn, nil
	}
	s.mu.Unlock()

	status, err := s.node.Up(ctx)
	if err != nil {
		// tsnet's error does not report whether the deadline passed. Carrying
		// ctx.Err alongside it keeps errors.Is(err, context.DeadlineExceeded)
		// true for the caller.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("tsnetserver: node did not join the tailnet in time: %w", errors.Join(err, ctxErr))
		}
		return "", fmt.Errorf("tsnetserver: join tailnet: %w", err)
	}
	if status == nil || status.Self == nil || status.Self.DNSName == "" {
		return "", errors.New("tsnetserver: node joined without a tailnet DNS name")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Close can complete while the join is in flight, since the lock is
	// released across it so shutdown never waits on control.
	if s.closed {
		return "", ErrClosed
	}
	s.fqdn = status.Self.DNSName
	return s.fqdn, nil
}

// FQDN reports the tailnet DNS name learned by Up, or the empty string before
// the node has joined.
func (s *Server) FQDN() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fqdn
}

// Listen exposes the node on the public internet at the configured
// Funnel port, which the tailnet policy must grant the node the funnel
// attribute to reach.
//
// The Funnel edge relays encrypted TCP rather than terminating it. tsnet
// returns a tls.Listener holding a certificate it obtains for the node, so TLS
// terminates here in tailgate's own process and the caller serves an ordinary
// http.Server over connections that are already decrypted. tailgate owns that
// TLS configuration and the private key behind it. Nothing passes
// tsnet.FunnelTLSConfig, so the minimum version and cipher suites are Go's
// defaults.
//
// The listener also serves tailnet peers dialing the same port, and those are
// the only connections WhoIs can put a person behind. Every upstream request
// is authenticated by bearer token either way, since Funnel strips tailnet
// identity and the token is the only identity signal a public request carries.
//
// The caller owns serving on the returned listener. StopAccepting closes it,
// which keeps shutdown sequenced.
func (s *Server) Listen() (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if s.listener != nil {
		return nil, fmt.Errorf("tsnetserver: funnel listener already started on %s", s.addr)
	}
	ln, err := s.node.ListenFunnel("tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: listen funnel on %s: %w", s.addr, err)
	}
	s.listener = ln
	return ln, nil
}

// ListenTailnet serves HTTPS on port to tailnet peers alone, under the node's
// own certificate. Funnel never routes this listener: every connection it
// accepts comes from a tailnet peer that WhoIs can resolve. The caller closes it.
func (s *Server) ListenTailnet(port int) (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	addr := net.JoinHostPort("", strconv.Itoa(port))
	if addr == s.addr {
		return nil, fmt.Errorf("tsnetserver: port %d is the Funnel listener's", port)
	}
	ln, err := s.node.ListenTLS("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: listen tailnet on %s: %w", addr, err)
	}
	return ln, nil
}

// StopAccepting closes the Funnel listener, the first step of graceful
// shutdown: no new connection is accepted while the caller drains transports
// and the node stays up for in-flight work. It is a no-op before the listener
// starts and on repeat calls.
func (s *Server) StopAccepting() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopAccepting()
}

func (s *Server) stopAccepting() error {
	if s.listener == nil || s.stopped {
		return nil
	}
	s.stopped = true
	if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("tsnetserver: stop funnel listener: %w", err)
	}
	return nil
}

// Close leaves the tailnet, the last step of shutdown. It stops the listener
// first if the caller has not, so an abrupt Close still stops accepting before
// the node goes away. Close is idempotent.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true

	err := s.stopAccepting()
	if closeErr := s.node.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		err = errors.Join(err, fmt.Errorf("tsnetserver: close node: %w", closeErr))
	}
	return err
}

// WhoIs resolves a tailnet peer address to the node and user behind it, which
// is how the authorization server learns who is approving a client. The
// address must be the peer's own tailnet address, which is what a direct
// connection to the Funnel listener reports. A Funnel connection reports the
// ingress relay instead, so the router never offers one here.
//
// The lookup goes to the embedded node's own map of peers, so a public
// address, or any address the tailnet has not assigned to a single node, is an
// error rather than a guess.
func (s *Server) WhoIs(ctx context.Context, peer netip.AddrPort) (*apitype.WhoIsResponse, error) {
	if !peer.IsValid() {
		return nil, errors.New("tsnetserver: no peer address to resolve")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	lc, err := s.node.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: local client: %w", err)
	}
	resp, err := lc.WhoIs(ctx, peer.String())
	if err != nil {
		return nil, fmt.Errorf("tsnetserver: whois %s: %w", peer, err)
	}
	if resp == nil || resp.Node == nil || resp.UserProfile == nil {
		return nil, fmt.Errorf("tsnetserver: whois %s: no node or user behind the address", peer)
	}
	return resp, nil
}
