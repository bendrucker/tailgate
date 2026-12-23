// Package router is tailgate's internet-facing HTTP handler.
//
// # Pipeline
//
// Panic recovery is outermost, then the Origin check, then routing. A request
// that resolves to an upstream passes an ordered slice of steps, each of which
// must pass before the next observes anything, and dispatch to the upstream's
// proxy.Transport is what survives them. [newPipeline] is the order and states
// what each position turns on. Authorization is one of those steps, so a
// Transport never sees an unauthenticated request and never spawns work for
// one.
//
// # Protocol revisions
//
// The router serves every MCP revision tailgate recognizes, deciding per
// request from MCP-Protocol-Version. Two of its steps turn on that answer.
// Session binding applies whenever the caller presents an Mcp-Session-Id,
// rather than whenever the declared revision has sessions, so a client cannot
// shed the binding by claiming a revision that dropped the header. Header
// validation applies only where the revision mirrors body fields into headers,
// because only then is there a pair that can disagree.
//
// # Routing
//
// Upstreams are addressed at /mcp/<name>, matched as exact membership in the
// configured set. The path is rejected outright if it carries percent-encoding
// or is not already clean, so /mcp//x, /mcp/x/../y, and /mcp/%2e%2e/y resolve
// to nothing rather than aliasing an upstream. The RFC 9728 well-known subtree
// routes to the metadata handler and can never reach an upstream.
//
// # Server settings
//
// The router bounds request bodies, and transports bound everything after the
// response headers. The header phase belongs to the http.Server, because the
// handler only runs once the headers are read, so [Server] builds one with
// those limits already applied.
package router

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"runtime/debug"
	"strings"
	"time"

	"tailscale.com/ipn"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/protocol"
	"github.com/bendrucker/tailgate/internal/proxy"
	"github.com/bendrucker/tailgate/internal/resource"
)

const (
	// PathPrefix is the path prefix every upstream is addressed under.
	PathPrefix = "/mcp/"
	// SessionHeader carries the MCP session identifier in both directions. It
	// belongs to the revisions through 2025-11-25. 2026-07-28 removed it.
	SessionHeader = protocol.SessionHeader
	// IdentityHeaderPrefix is proxy.IdentityHeaderPrefix, the prefix reserved
	// for headers tailgate sets about the caller.
	IdentityHeaderPrefix = proxy.IdentityHeaderPrefix
)

// Defaults applied when Options leaves the corresponding field zero.
const (
	// DefaultMaxBodyBytes bounds a request body. An MCP client request is a
	// single JSON-RPC message, so a megabyte is generous.
	DefaultMaxBodyBytes = 1 << 20
	// DefaultMaxSessions bounds the session-binding table.
	DefaultMaxSessions = 4096
	// DefaultSessionTTL expires a binding whose session has gone quiet. It is
	// well past any live MCP session's idle period, because expiry retires the
	// session: the holder's next request is refused and it must re-initialize.
	DefaultSessionTTL = time.Hour
)

// Header-phase limits [Server] applies. They bound what a caller can spend
// before any handler runs, which is the one window no router or transport
// control covers.
const (
	// DefaultReadHeaderTimeout bounds the header phase against a client that
	// dribbles headers to hold a connection open.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultMaxHeaderBytes bounds the request line and headers together, so an
	// unauthenticated caller cannot spend more than this on a request target
	// that routes nowhere.
	DefaultMaxHeaderBytes = 64 << 10
	// DefaultIdleTimeout reclaims a kept-alive connection between requests. It
	// never applies to a request in flight, so an SSE stream is unaffected.
	DefaultIdleTimeout = 2 * time.Minute
	// DefaultBodyTimeout bounds how long a request body may take to arrive. A
	// body is one JSON-RPC message or a form and never needs longer.
	DefaultBodyTimeout = 30 * time.Second
)

// Reasons recorded on the audit log for refusals the router makes itself,
// ahead of or alongside the policy decision.
const (
	ReasonNoToken                = "no bearer token presented"
	ReasonMalformedAuthorization = "malformed Authorization header"
	ReasonInvalidToken           = "token rejected by the issuer"
	ReasonVerifierUnavailable    = "token verification unavailable"
	ReasonOriginNotAllowed       = "origin not allowed"
	ReasonSessionBound           = "session bound to a different identity"
)

// Verifier validates a bearer token against an upstream's canonical resource
// URI and holds the request it admits: the context it returns is the request's
// from then on and ends if the token's grant is revoked or the token expires,
// and release is called when the request ends. *auth.Tokens implements it.
type Verifier interface {
	Hold(ctx context.Context, token, resource string) (held context.Context, id auth.Identity, release func(), err error)
}

// Authorizer evaluates policy for a verified identity. *auth.Authorizer
// implements it.
type Authorizer interface {
	Authorize(id auth.Identity, upstream string) auth.Decision
}

// AuthServer serves the authorization-server endpoints at tailgate's own
// origin: metadata, /authorize, and /token. It owns its own path set, so
// the router asks. *authserver.Server implements it.
type AuthServer interface {
	Handles(path string) bool
	http.Handler
}

// Site serves tailgate's unauthenticated origin surface: the root page and
// the favicon icon crawlers index. It owns its own path set, like AuthServer.
// *site.Site implements it.
type Site interface {
	// Handles reports whether the path belongs to the site.
	Handles(path string) bool
	http.Handler
}

// Upstream is one routable MCP upstream.
type Upstream struct {
	// Name is the single path segment addressing the upstream at /mcp/<name>.
	// It is also the name resource.URLs canonicalizes into the audience the
	// token must carry.
	Name string
	// Transport serves the upstream once the request is authorized.
	Transport proxy.Transport
	// TransportManagesSessions waives the router's binding of Mcp-Session-Id to
	// the authenticated identity. Set it only for a transport that mints and
	// binds its own sessions, which is stdiotransport. Left false, the router
	// binds, so an upstream wired without a considered answer gets the
	// protection rather than losing it silently.
	TransportManagesSessions bool
}

// Options configures a Router. Every collaborator is injected: the router
// reads no global state and registers nothing.
type Options struct {
	// Upstreams is the routable set. A name outside it is a 404.
	Upstreams []Upstream
	// Resources mints each upstream's canonical resource URI and the
	// WWW-Authenticate challenge pointing at its metadata document.
	Resources *resource.URLs
	// Metadata serves the RFC 9728 well-known subtree. A nil handler answers
	// 404 there, which breaks discovery but never routes to an upstream.
	Metadata http.Handler
	// AuthServer serves the authorization-server surface at tailgate's own
	// origin. Nil leaves those paths unrouted, so no client can obtain a
	// token. Tests use that to exercise the resource surface alone.
	AuthServer AuthServer
	// Site serves the unauthenticated origin surface: the root page and the
	// favicon. Nil leaves those paths unrouted, which only costs the origin an
	// icon.
	Site Site
	// Verifier and Authorizer gate every upstream request.
	Verifier   Verifier
	Authorizer Authorizer
	// Audit records every authorization decision. A nil Logger writes to
	// slog.Default rather than dropping decisions.
	Audit *audit.Logger
	// AllowedOrigins is the set of browser origins permitted to reach tailgate,
	// normally just the canonical Funnel origin. An empty set refuses every
	// request that carries an Origin header; requests without one, which is
	// every non-browser MCP client, are unaffected.
	AllowedOrigins []string
	// MaxBodyBytes bounds a request body. Zero or less uses
	// DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// MaxSessions bounds the session-binding table. Zero or less uses
	// DefaultMaxSessions.
	MaxSessions int
	// SessionTTL expires an idle binding. Zero or less uses DefaultSessionTTL.
	SessionTTL time.Duration
	// Logger receives request-path events that are not authorization
	// decisions. Nil uses slog.Default.
	Logger *slog.Logger
	// Clock drives session-binding expiry. Nil uses time.Now.
	Clock func() time.Time
}

// Router serves the public surface: discovery metadata, and authorized,
// credential-stripped requests to each upstream's transport.
type Router struct {
	upstreams  map[string]*upstream
	resources  *resource.URLs
	metadata   http.Handler
	authServer AuthServer
	site       Site
	verifier   Verifier
	authorizer Authorizer
	audit      *audit.Logger
	origins    map[string]bool
	maxBody    int64
	sessions   *sessionBindings
	logger     *slog.Logger

	// origin guards every path tailgate serves, so it runs ahead of routing
	// rather than as part of the upstream pipeline.
	origin   step
	pipeline []step
}

// upstream is one configured route with its precomputed audience.
type upstream struct {
	name         string
	transport    proxy.Transport
	bindSessions bool
	resourceURL  string
}

// New builds a Router from opts. It fails on a missing collaborator rather
// than degrading: a router without a verifier or an audience source could only
// serve requests it cannot authenticate.
//
// Serve the result with [Server]. The router runs after the request headers
// are read, so nothing here defends against a client that dribbles them.
func New(opts Options) (*Router, error) {
	if opts.Resources == nil {
		return nil, errors.New("router: nil resource URLs")
	}
	if opts.Verifier == nil {
		return nil, errors.New("router: nil verifier")
	}
	if opts.Authorizer == nil {
		return nil, errors.New("router: nil authorizer")
	}

	upstreams := make(map[string]*upstream, len(opts.Upstreams))
	for _, u := range opts.Upstreams {
		if err := resource.ValidateName(u.Name); err != nil {
			return nil, err
		}
		if u.Transport == nil {
			return nil, fmt.Errorf("router: upstream %q has no transport", u.Name)
		}
		if _, ok := upstreams[u.Name]; ok {
			return nil, fmt.Errorf("router: duplicate upstream %q", u.Name)
		}
		upstreams[u.Name] = &upstream{
			name:         u.Name,
			transport:    u.Transport,
			bindSessions: !u.TransportManagesSessions,
			resourceURL:  opts.Resources.ResourceURL(u.Name),
		}
	}

	origins := make(map[string]bool, len(opts.AllowedOrigins))
	for _, origin := range opts.AllowedOrigins {
		normalized := normalizeOrigin(strings.TrimSuffix(strings.TrimSpace(origin), "/"))
		if normalized == "" {
			return nil, fmt.Errorf("router: allowed origin %q is not an absolute origin", origin)
		}
		origins[normalized] = true
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	rt := &Router{
		upstreams:  upstreams,
		resources:  opts.Resources,
		metadata:   opts.Metadata,
		authServer: opts.AuthServer,
		site:       opts.Site,
		verifier:   opts.Verifier,
		authorizer: opts.Authorizer,
		audit:      opts.Audit,
		origins:    origins,
		maxBody:    maxBody,
		sessions:   newSessionBindings(opts.MaxSessions, opts.SessionTTL, opts.Clock),
		logger:     logger,
	}
	rt.origin = originStep{rt}
	rt.pipeline = newPipeline(rt)
	return rt, nil
}

// Server returns an http.Server serving h with the header-phase limits every
// internet-facing tailgate listener needs. It exists so wiring a listener
// cannot omit them: a zero-valued http.Server reads headers with no deadline
// and no useful size bound, and a client that dribbles them holds a connection
// without ever reaching the handler's defenses.
//
// ReadTimeout and WriteTimeout stay zero deliberately. An MCP response may be
// an SSE stream held open for the life of a session, so a whole-request
// deadline would sever it. Each transport bounds its own exchange instead, and
// the request body gets a deadline of its own that ends once it has arrived.
func Server(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           boundBody(h, DefaultBodyTimeout),
		ConnContext:       connContext,
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
		IdleTimeout:       DefaultIdleTimeout,
	}
}

// boundBody gives each request body until timeout to arrive. The deadline is lifted
// when the body ends and never reaches into the response. A handler that
// answers without reading the body leaves it standing, which is what bounds
// the drain net/http runs before it writes that answer.
func boundBody(h http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			control := http.NewResponseController(w)
			if err := control.SetReadDeadline(time.Now().Add(timeout)); err == nil {
				r.Body = &deadlineBody{ReadCloser: r.Body, control: control}
			}
		}
		h.ServeHTTP(w, r)
	})
}

// deadlineBody lifts the read deadline once the body has been read to its end.
type deadlineBody struct {
	io.ReadCloser

	control *http.ResponseController
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		_ = b.control.SetReadDeadline(time.Time{})
	}
	return n, err
}

// connContext puts the address the connection came from where logs and the
// authorization server can read it. It belongs to [Server] for the same reason
// the header-phase limits do: an unpopulated address is not an error anywhere
// downstream, it silently degrades what the request can be attributed to.
//
// http.Server calls it from the accept loop, ahead of the goroutine whose
// recovery covers a handler, so a panic here ends the process and takes every
// other connection with it. One is recovered into the context the connection
// arrived with, which carries no peer address: a connection that could not be
// inspected identifies no one.
func connContext(parent context.Context, c net.Conn) (ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Default().Error("panic reading a connection's addresses",
				"panic", recovered,
				"stack", string(debug.Stack()),
			)
			ctx = parent
		}
	}()
	ctx = auth.WithClientAddr(parent, clientAddr(c))
	if peer, ok := peerAddr(c); ok {
		ctx = auth.WithPeerAddr(ctx, peer)
	}
	return ctx
}

// unwrap strips the TLS layer the Funnel listener adds so the connection
// underneath can be inspected.
func unwrap(c net.Conn) net.Conn {
	if tc, ok := c.(*tls.Conn); ok {
		return tc.NetConn()
	}
	return c
}

// clientAddr recovers the address the request originated from. Over Funnel the
// connection's RemoteAddr is the relaying tailnet node, and the client's own
// address is carried on the [ipn.FunnelConn] the TLS listener wraps. An address
// that cannot be recovered comes back as the zero Addr.
func clientAddr(c net.Conn) netip.Addr {
	c = unwrap(c)
	if fc, ok := c.(*ipn.FunnelConn); ok {
		return fc.Src.Addr()
	}
	if ap, ok := remoteAddrPort(c); ok {
		return ap.Addr()
	}
	return netip.Addr{}
}

// peerAddr recovers the tailnet address a direct connection came from, which
// WhoIs can resolve to a person. A Funnel connection yields nothing: its
// RemoteAddr is the Tailscale ingress relay, itself a tailnet peer, and
// resolving it would name the relay as the person authorizing a client.
func peerAddr(c net.Conn) (netip.AddrPort, bool) {
	c = unwrap(c)
	if _, ok := c.(*ipn.FunnelConn); ok {
		return netip.AddrPort{}, false
	}
	return remoteAddrPort(c)
}

// remoteAddrPort parses the connection's remote address. A connection may
// have none: tsnet's netstack returns a nil net.Addr once the peer has reset
// the connection, which a tailnet peer can arrange between its handshake and
// the accept.
func remoteAddrPort(c net.Conn) (netip.AddrPort, bool) {
	if c == nil {
		return netip.AddrPort{}, false
	}
	remote := c.RemoteAddr()
	if remote == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil || !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// ServeHTTP runs the request pipeline. The panic recovery is outermost, so a
// panic anywhere below it becomes a 500 and never reaches an upstream.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := newResponseRecorder(w)
	defer rt.recoverPanic(rec, r)
	rt.route(rec, r)
}

// Authorize evaluates the router's policy, so consent can refuse a person
// that no rule would let reach the upstream before issuing them a token.
func (rt *Router) Authorize(id auth.Identity, upstream string) auth.Decision {
	return rt.authorizer.Authorize(id, upstream)
}

// HasUpstream reports whether name is a configured upstream.
func (rt *Router) HasUpstream(name string) bool {
	_, ok := rt.upstreams[name]
	return ok
}

// Shutdown drains every upstream transport concurrently and returns the first
// error, or ctx's error if the drain deadline passes first.
func (rt *Router) Shutdown(ctx context.Context) error {
	errs := make(chan error, len(rt.upstreams))
	for _, up := range rt.upstreams {
		go func() { errs <- up.transport.Shutdown(ctx) }()
	}
	var err error
	for range rt.upstreams {
		err = errors.Join(err, <-errs)
	}
	return err
}

// Close tears down every upstream transport, abandoning in-flight work.
func (rt *Router) Close() error {
	var err error
	for _, up := range rt.upstreams {
		err = errors.Join(err, up.transport.Close())
	}
	return err
}

func (rt *Router) route(rec *responseRecorder, r *http.Request) {
	name, routed := upstreamName(r.URL)
	ex := &exchange{rec: rec, r: r, up: rt.upstreams[name]}

	// The origin check guards every path tailgate serves, not upstreams alone,
	// so it runs here rather than in the pipeline. The upstream is resolved
	// first all the same, because a denial audits the name only when the path
	// named a configured one.
	if ref := rt.origin.check(ex); ref != nil {
		rt.answer(ex, ref)
		return
	}

	// Discovery is the one surface that produces no authorization decision, so
	// without this line a client's whole pre-token conversation is invisible and
	// a client that reads the documents looks identical to one that never
	// arrived. Volume is bounded: a client fetches these once per connection.
	if isMetadataPath(r.URL) {
		rt.logRequest("discovery request", r)
		if rt.metadata == nil {
			http.NotFound(rec, r)
			return
		}
		rt.metadata.ServeHTTP(rec, r)
		return
	}

	// The authorization server's endpoints are unauthenticated by nature:
	// discovery is public, a token exchange is what the client does before it
	// has a token, and consent is authenticated by the tailnet connection
	// rather than a bearer. They resolve ahead of upstream routing and can
	// never reach one.
	if rt.authServer != nil && rt.authServer.Handles(r.URL.Path) {
		rt.logRequest("authorization server request", r)
		rt.authServer.ServeHTTP(rec, r)
		return
	}

	// The site is public like discovery, and it logs for the same reason:
	// without this line an icon crawler's visit is indistinguishable from one
	// that never came, and the crawl is the event the operator is waiting on
	// after configuring an icon.
	if rt.site != nil && rt.site.Handles(r.URL.Path) {
		rt.logRequest("site request", r)
		rt.site.ServeHTTP(rec, r)
		return
	}

	if !routed || ex.up == nil {
		// Unrouted requests are the internet's background noise, so they are
		// not audit decisions: nothing was authorized or refused. They log at
		// Info because the alternative is a client probing paths tailgate does
		// not serve, which is invisible at any lower level and is exactly how a
		// client that guesses its endpoints fails.
		rt.logRequest("no route", r)
		rt.answer(ex, refuse(proxy.StatusOf(proxy.ErrUnknownUpstream), "not found"))
		return
	}
	rt.serveUpstream(ex)
}

// dispatch hands the request to the transport with the caller's credentials
// removed and their identity moved into the context, which is the only channel
// an upstream can trust.
func (rt *Router) dispatch(ex *exchange) {
	if ex.up.bindSessions {
		// The callback outlives the request the recorder holds it for, and a
		// stream can hold it open for the life of a session. Capturing the
		// fields rather than the exchange keeps the buffered body out of what
		// stays reachable for that whole time.
		r, up, id := ex.r, ex.up, ex.identity
		ex.rec.onHeader = func(status int, header http.Header) {
			rt.recordSession(r, up, id, status, header)
		}
	}

	outbound := ex.r.Clone(auth.WithIdentity(ex.r.Context(), ex.identity))
	proxy.StripRequest(outbound)
	outbound.URL.Path = "/"
	outbound.URL.RawPath = ""
	// A reverse proxy concatenates the inbound query onto the target's rather
	// than replacing it, so a query surviving here adds parameters to the
	// endpoint the operator configured. MCP defines none.
	outbound.URL.RawQuery = ""
	outbound.URL.ForceQuery = false

	ex.up.transport.ServeHTTP(ex.rec, outbound)
	if ref := endedInFlight(rt, ex); ref != nil {
		rt.answer(ex, ref)
	}
}

// isMetadataPath reports whether the request addresses the RFC 9728 well-known
// subtree. The metadata handler re-matches the full path itself, so the whole
// subtree is routed to it and nothing under it can fall through to an upstream.
func isMetadataPath(u *url.URL) bool {
	return u.Path == resource.MetadataPathPrefix || strings.HasPrefix(u.Path, resource.MetadataPathPrefix+"/")
}

// upstreamName extracts the upstream name from an upstream request path. The
// path must already be clean and free of percent-encoding: an encoded or
// traversable path is rejected rather than normalized, so no two request
// targets can ever resolve to one upstream.
func upstreamName(u *url.URL) (string, bool) {
	if u.EscapedPath() != u.Path {
		return "", false
	}
	if u.Path != path.Clean(u.Path) {
		return "", false
	}
	name, ok := strings.CutPrefix(u.Path, PathPrefix)
	if !ok || name == "" || strings.Contains(name, "/") {
		return "", false
	}
	return name, true
}

var _ http.Handler = (*Router)(nil)
