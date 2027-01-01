package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/tlsingress"
)

const (
	// joinTimeout bounds an unattended join. A node with no auth key and no
	// saved state cannot authenticate itself, and tsnet's fallback is to print
	// a login URL every few seconds forever. Under launchd nobody reads that
	// log, so an unbounded wait is a process launchd considers healthy while it
	// serves nothing.
	joinTimeout = 90 * time.Second
	// interactiveJoinTimeout bounds a join that --open-login put in front of a
	// person, whose approval takes longer than any network round trip.
	interactiveJoinTimeout = 5 * time.Minute
)

// placeholderTailnet fills an unset node.tailnet, whose name tailgate learns
// only by joining.
const placeholderTailnet = "tailnet.invalid"

// ingress accepts tailgate's connections from the internet. Each adapter
// computes the public origin, adds the checks its mode needs ahead of routing,
// and reports each connection's client address, so nothing outside an adapter
// branches on ingress.mode.
type ingress interface {
	// Up brings the ingress up and returns the origin every canonical URL
	// names.
	Up(ctx context.Context) (origin, error)
	// Offline is the origin Up would return, as far as config alone can tell.
	Offline() (origin, error)
	// Wrap adds the checks this ingress needs ahead of routing.
	Wrap(next http.Handler) http.Handler
	// Tailnet is the tailnet node behind the ingress, or nil when it joins
	// none.
	Tailnet() tailnet
	Listen() (net.Listener, error)
	Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool)
	closer
}

// tailnet is a joined node. The admin console listens on it and lists the
// tailnet's people from it.
type tailnet interface {
	ListenTailnet(port int) (net.Listener, error)
	Users(ctx context.Context) ([]auth.Identity, error)
}

// directory names the person behind a tailnet connection, and says whether
// someone it named is still on the tailnet.
type directory interface {
	Identify(ctx context.Context, peer netip.AddrPort) (auth.Identity, error)
	Member(ctx context.Context, subject string) (bool, error)
}

// closer stops new connections, then ends the ones still open.
type closer interface {
	StopAccepting() error
	Close() error
}

// origin is the host and port clients use, without a scheme.
type origin struct {
	host string
	port int
}

// endpoint is a tailnet node or a local TLS listener, which an adapter wraps.
type endpoint interface {
	Up(ctx context.Context) (string, error)
	Listen() (net.Listener, error)
	Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool)
	closer
}

// funnel serves through Tailscale Funnel on the embedded node, whose name the
// control server decides at join.
type funnel struct {
	endpoint

	tailnet tailnet
	node    config.Node
	public  config.Ingress
	timeout time.Duration
}

func (f funnel) Up(ctx context.Context) (origin, error) {
	fqdn, err := joinTailnet(ctx, f.endpoint, f.timeout)
	if err != nil {
		return origin{}, err
	}
	if err := expectedFQDN(f.node, fqdn); err != nil {
		return origin{}, err
	}
	return f.origin(fqdn)
}

func (f funnel) Offline() (origin, error) {
	public, _, hasPublic := f.public.Public()
	switch {
	case f.node.FQDN() != "":
		return f.origin(f.node.FQDN())
	case hasPublic:
		return f.origin(public)
	default:
		return f.origin(f.node.Hostname + "." + placeholderTailnet)
	}
}

// origin pins a configured public URL to the name the node joined as.
func (f funnel) origin(joined string) (origin, error) {
	host := strings.ToLower(strings.TrimSuffix(joined, "."))
	if public, _, ok := f.public.Public(); ok && public != host {
		return origin{}, fmt.Errorf("joined the tailnet as %q, but ingress.public_url names %q", joined, public)
	}
	return origin{host: joined, port: f.node.Port}, nil
}

func (funnel) Wrap(h http.Handler) http.Handler { return h }

func (f funnel) Tailnet() tailnet { return f.tailnet }

// tlsIngress terminates TLS on its own listener at the configured public URL.
type tlsIngress struct {
	endpoint

	host string
	port int
}

func (t tlsIngress) Up(ctx context.Context) (origin, error) {
	if _, err := t.endpoint.Up(ctx); err != nil {
		return origin{}, err
	}
	return t.Offline()
}

func (t tlsIngress) Offline() (origin, error) { return origin{host: t.host, port: t.port}, nil }

func (tlsIngress) Tailnet() tailnet { return nil }

// Wrap answers 421 to a request whose Host is not the public origin, since
// nothing in front of the listener has checked it.
func (t tlsIngress) Wrap(h http.Handler) http.Handler {
	return tlsingress.RequireHost(t.host, t.port, h)
}

// joinTimeoutFor reports how long tailgate waits for the join, which depends
// on what it is waiting for: an unattended start has only the auth key it was
// given, while --open-login is waiting on a person to approve a login in a
// browser.
func joinTimeoutFor(opts options) time.Duration {
	if opts.OpenLoginURL {
		return interactiveJoinTimeout
	}
	return joinTimeout
}

// joinTailnet bounds the join, so a node that cannot authenticate is a startup
// failure rather than a process that runs forever without serving.
//
// The error names both remedies, since the log it lands in is all a launchd
// deployment leaves behind.
func joinTailnet(ctx context.Context, in endpoint, timeout time.Duration) (string, error) {
	joining, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fqdn, err := in.Up(joining)
	switch {
	case err == nil:
		return fqdn, nil
	// A canceled parent is the signal that asked tailgate to stop, which main
	// reports as the shutdown it is rather than a failure to join.
	case ctx.Err() != nil:
		return "", err
	case errors.Is(err, context.DeadlineExceeded):
		return "", fmt.Errorf("the node did not join within %s. Set TS_AUTHKEY to join unattended, or run once with --open-login on a machine with a browser to authorize interactively. The node key persists in the configured state_dir, so later starts do not log in again: %w", timeout, err)
	default:
		return "", err
	}
}

// expectedFQDN checks the name the join reported against the one the config
// names, when it names one.
//
// The control server decides the node's name: a hostname already taken comes
// back with a suffix appended. Every canonical resource URI is built from that
// name, so an unexpected one silently shifts every audience away from the URL
// each client was configured with, and each request fails at the audience
// check with nothing pointing at the cause. Refusing to serve reports it once,
// at startup, against the name a reviewer can compare to the config.
func expectedFQDN(node config.Node, joined string) error {
	expected := node.FQDN()
	if expected == "" {
		return nil
	}
	if actual := strings.ToLower(strings.TrimSuffix(joined, ".")); actual != strings.ToLower(expected) {
		return fmt.Errorf("joined the tailnet as %q, but the config expects %q: every resource URI would differ from the one clients were configured with", actual, expected)
	}
	return nil
}
