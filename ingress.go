package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/tlsingress"
)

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
	Tailnet() any
	Listen() (net.Listener, error)
	Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool)
	closer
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

func (f funnel) Tailnet() any { return f.endpoint }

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

func (tlsIngress) Tailnet() any { return nil }

// Wrap answers 421 to a request whose Host is not the public origin, since
// nothing in front of the listener has checked it.
func (t tlsIngress) Wrap(h http.Handler) http.Handler {
	return tlsingress.RequireHost(t.host, t.port, h)
}
