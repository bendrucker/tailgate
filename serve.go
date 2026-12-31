package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
	"github.com/bendrucker/tailgate/internal/cimd"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/resource"
	"github.com/bendrucker/tailgate/internal/router"
	"github.com/bendrucker/tailgate/internal/tlsingress"
)

const (
	// drainTimeout bounds the transport drain. An MCP session's SSE stream
	// stays open until its client goes away, so a drain without a deadline is a
	// hang.
	drainTimeout = 30 * time.Second
	// closeTimeout bounds the wait for the connections the transport drain does
	// not cover: a request at the authorization server, which may be waiting
	// on a client metadata fetch, has reached no transport. The clock is
	// separate so a transport that spends the entire drain budget still leaves
	// those connections a window to close cleanly rather than being severed.
	closeTimeout = 10 * time.Second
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

// options carries the invocation's run-mode choices, which are the caller's
// rather than the deployment's and so live on the command line instead of in
// the config file.
type options struct {
	// OpenLoginURL opens the interactive login URL in the default browser when
	// the node joins without an auth key.
	OpenLoginURL bool
	// ConfigPath is the file cfg was loaded from, which a SIGHUP loads again.
	ConfigPath string
	// Level is the logger's level. The file's log_level sets it, so a reload
	// applies a new one. Nil leaves the level where the caller put it.
	Level *slog.LevelVar
	// OpenAnchor opens the token file's key and generation. Nil opens the
	// keychain item for the node.
	OpenAnchor func(config.Node) (auth.Anchor, error)
	// ClientMetadata fetches client metadata documents. Nil is
	// cimd.NewClient, whose egress guard a stand-in goes without.
	ClientMetadata *http.Client
}

// ingress is how tailgate is reached. Up brings it online and reports the host
// every canonical URL is built from, Listen accepts its connections, and
// Addresses reports where each came from. StopAccepting and Close are the two
// shutdown steps the transport drain sits between. *tsnetserver.Server
// implements it, and a test's stand-in lets the startup and shutdown sequence
// run without a control server.
type ingress interface {
	Up(ctx context.Context) (string, error)
	Listen() (net.Listener, error)
	Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool)
	StopAccepting() error
	Close() error
}

// serve runs tailgate on in until ctx is canceled or the listener fails, with
// identify resolving the person behind a consent page. The ingress is brought
// up here rather than built here, so the whole sequence runs against a tailnet
// or against a test's stand-in for one.
//
// The order is forced by what each step learns from the one before it: the
// canonical resource URLs need the FQDN the join reports, the authorization
// server needs those URLs and identify, and the router needs all of it.
// Nothing serves until every one of them succeeds, so a startup failure is
// downtime rather than an unauthenticated window.
func serve(ctx context.Context, logger *slog.Logger, in ingress, identify authserver.Identify, cfg *config.Config, opts options) error {
	// The ingress closes on every path out of here, including the one where
	// the drain already closed it. Close is idempotent, so the two do not
	// conflict.
	defer in.Close()

	fqdn, err := joinTailnet(ctx, in, joinTimeoutFor(opts))
	if err != nil {
		return err
	}
	logger.Info("ingress up", "mode", cfg.Ingress.ModeName(), "host", fqdn, "consent", cfg.Consent.Profile())

	if err := expectedFQDN(cfg.Node, fqdn); err != nil {
		return err
	}
	port, err := publicPort(cfg, fqdn)
	if err != nil {
		return err
	}

	urls, err := resource.NewURLs(fqdn, port)
	if err != nil {
		return err
	}

	// tailgate issues its own tokens. The store and the authorization server
	// around it are built once here: they hold every token a client has, so a
	// reload must never rebuild them. The router is what a reload rebuilds,
	// and the authorization server reaches the current one through the
	// reloader for its upstream check, which is why the reloader is built
	// before the router it will serve.
	openAnchor := opts.OpenAnchor
	if openAnchor == nil {
		openAnchor = openKeychainAnchor
	}
	stateFile := tokenOptions(cfg.Node, logger, openAnchor)
	tokens := auth.NewTokens(stateFile...)
	routes := newReloader(opts.ConfigPath, cfg, opts.Level, logger)
	defer routes.Close()

	metadata := opts.ClientMetadata
	if metadata == nil {
		metadata = cimd.NewClient()
	}
	authServer, err := authserver.New(authserver.Options{
		Resources:   urls,
		HasUpstream: routes.HasUpstream,
		Authorize:   routes.Authorize,
		Tokens:      tokens,
		Identify:    identify,
		Clients:     cimd.NewFetcher(metadata),
		Logger:      logger,
		// Enrollment codes come from the admin socket in state_dir. Without
		// one there is nowhere to create a code, so the first approval
		// enrolls instead. Config refuses the passkey profile without one.
		FirstUseEnrollment: cfg.Node.StateDir == "",
		People:             people(cfg.Consent),
	})
	if err != nil {
		return err
	}

	status := consoleStatus{
		fqdn: strings.TrimSuffix(fqdn, "."), started: time.Now(), persistent: len(stateFile) > 0,
		routes: routes, tokens: tokens, tailnet: tailnetDirectory(in),
	}
	if cfg.Node.StateDir != "" {
		stopAdmin, err := serveAdmin(ctx, logger, admin.SocketPath(cfg.Node.StateDir), authServer, routes, status.report)
		if err != nil {
			return err
		}
		defer stopAdmin()
	} else {
		logger.Warn("no state_dir, so there is no admin socket for enrollment codes and a person's first approval enrolls their passkey")
	}

	auditor := audit.New(logger)
	if err := routes.start(cfg, func(cfg *config.Config) (served, error) {
		rt, err := handler(cfg, urls, tokens, authServer, logger, auditor)
		if err != nil {
			return nil, err
		}
		return rt, nil
	}); err != nil {
		return err
	}

	// SIGHUP's default disposition ends the process, so the handler is in
	// place before anything serves.
	hup := make(chan os.Signal, 1)
	notifyReload(hup)
	defer signal.Stop(hup)
	go reloadOnSignal(ctx, hup, routes)

	if cfg.Admin != nil {
		stopConsole, err := serveConsole(logger, in, cfg.Admin, status, urls, authServer, identify)
		if err != nil {
			return err
		}
		defer stopConsole()
	}

	listener, err := in.Listen()
	if err != nil {
		return err
	}

	served := logRequests(logger, routes)
	if cfg.Ingress.ModeName() == config.IngressTLS {
		served = tlsingress.RequireHost(fqdn, port, served)
	}
	server := router.Server(served, in.Addresses)
	serving := make(chan error, 1)
	go func() { serving <- server.Serve(listener) }()

	for _, upstream := range cfg.Upstreams {
		logger.Info("serving upstream", "name", upstream.Name, "resource", urls.ResourceURL(upstream.Name))
	}

	select {
	case err := <-serving:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		return drain(logger, in, server, routes)
	}
}

// people are the identities the passkey profile signs in, or nil under the
// tailnet profile.
func people(consent config.Consent) []auth.Identity {
	if consent.Profile() != config.IdentityPasskey {
		return nil
	}
	identities := make([]auth.Identity, len(consent.People))
	for i, p := range consent.People {
		identities[i] = auth.Identity{Subject: p.ID, Email: p.Email, Claims: map[string]any{"name": p.Name}}
	}
	return identities
}

// serveAdmin serves the control socket at path until the returned stop runs.
func serveAdmin(ctx context.Context, logger *slog.Logger, path string, enroller admin.Enroller, reloader admin.Reloader, status admin.StatusFunc) (func(), error) {
	ln, err := admin.Listen(ctx, path)
	if err != nil {
		return nil, err
	}
	server := admin.Server(enroller, reloader, status, logger)
	go func() { _ = server.Serve(ln) }()
	logger.Info("admin socket listening", "path", path)
	return func() { _ = server.Close() }, nil
}

// A refused reload is logged by the reloader and leaves the running
// configuration in service, so there is nothing for the loop to do with the
// error.
func reloadOnSignal(ctx context.Context, signals <-chan os.Signal, routes *reloader) {
	for {
		select {
		case <-signals:
			_ = routes.Reload()
		case <-ctx.Done():
			return
		}
	}
}

// tokenFileName is the token tables' file inside node.state_dir.
const tokenFileName = "tokens.json"

// tokenOptions keeps the token tables in node.state_dir so they survive a
// restart, under a key and generation that open reads from the keychain. With
// no state_dir configured, tsnet picks its own directory and tailgate has
// nowhere it is sure of to write, so the tables stay in memory. They stay in
// memory too when the keychain is unavailable: on a build without it, or for
// a binary the item's access list does not trust. That start logs why, and
// the file is left for a start that can read it.
func tokenOptions(node config.Node, logger *slog.Logger, open func(config.Node) (auth.Anchor, error)) []auth.TokensOption {
	if node.StateDir == "" {
		return nil
	}
	anchor, err := open(node)
	if err != nil {
		logger.Error("token key unavailable, so tokens are kept in memory and a restart sends every client back through consent", "err", err)
		return nil
	}
	path := filepath.Join(node.StateDir, tokenFileName)
	return []auth.TokensOption{auth.WithStateFile(path, anchor, func(err error) {
		logger.Error("token file", "path", path, "err", err)
	})}
}

// openKeychainAnchor opens the anchor in the keychain item for node.
func openKeychainAnchor(node config.Node) (auth.Anchor, error) {
	item, err := keychainItem(node)
	if err != nil {
		return nil, err
	}
	return openAnchor(item)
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
func joinTailnet(ctx context.Context, in ingress, timeout time.Duration) (string, error) {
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

// publicPort is the port every canonical URL names: the public URL's under
// TLS ingress, and node.port under Funnel, where a configured public URL must
// name the host the node joined as.
func publicPort(cfg *config.Config, joined string) (int, error) {
	host, port, ok := cfg.Ingress.Public()
	if cfg.Ingress.ModeName() == config.IngressTLS {
		return port, nil
	}
	if ok && host != strings.ToLower(strings.TrimSuffix(joined, ".")) {
		return 0, fmt.Errorf("joined the tailnet as %q, but ingress.public_url names %q", joined, host)
	}
	return cfg.Node.Port, nil
}

// connections is the shutdown half of *http.Server. drain takes it as an
// interface because a real http.Server that never served returns from Shutdown
// before it has done anything, which leaves the end of the chain unobservable.
type connections interface {
	Shutdown(ctx context.Context) error
	Close() error
}

// drain stops accepting, lets in-flight work finish, and only then tears
// anything down. Transports drain ahead of the HTTP server because the server
// waits on handlers the transports are still holding open, and the ingress
// closes last, once nothing it carries is still in flight.
func drain(logger *slog.Logger, in ingress, server connections, rt served) error {
	logger.Info("draining", "timeout", drainTimeout)

	stopped := in.StopAccepting()

	draining, cancelDraining := context.WithTimeout(context.Background(), drainTimeout)
	defer cancelDraining()

	drained := rt.Shutdown(draining)
	if drained != nil {
		logger.Warn("upstreams did not drain", "err", drained)
	}

	closing, cancelClosing := context.WithTimeout(context.Background(), closeTimeout)
	defer cancelClosing()

	if err := server.Shutdown(closing); err != nil {
		logger.Warn("connections did not close", "err", err)
		// Close severs whatever the deadline left, so shutdown terminates.
		drained = errors.Join(drained, server.Close())
	}
	return errors.Join(stopped, drained, in.Close())
}
