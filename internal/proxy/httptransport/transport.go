// Package httptransport reverse-proxies streamable HTTP MCP upstreams.
package httptransport

import (
	"context"
	"errors"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/proxy"
)

// defaultExchangeTimeout bounds a complete non-SSE exchange: writing the
// request, waiting for headers, and reading the body. SSE streams are exempt
// once their content type is known.
const defaultExchangeTimeout = time.Minute

// Transport proxies one upstream's MCP endpoint. The upstream owns the
// protocol: it mints Mcp-Session-Id, chooses JSON or SSE per POST, and
// numbers SSE events. The proxy's job is fidelity, so session headers and SSE
// bytes (event ids, retry fields, framing) pass through unmodified and
// unbuffered.
type Transport struct {
	proxy           *httputil.ReverseProxy
	dialer          *http.Transport
	exchangeTimeout time.Duration
	drain           proxy.Drain
	forwardUserID   bool
	forwardIdentity bool
}

type exchangeTimerKey struct{}

// Option configures a Transport at construction.
type Option func(*Transport)

// ForwardUserID sends the authorized caller's hashed user ID to the upstream.
func ForwardUserID() Option {
	return func(t *Transport) { t.forwardUserID = true }
}

// ForwardIdentity sends the authorized caller to the upstream in the identity
// headers. An upstream may be a third party. The caller's login name reaches
// it only when the operator opts that upstream in.
func ForwardIdentity() Option {
	return func(t *Transport) { t.forwardIdentity = true }
}

// Socket dials the upstream over the Unix-domain socket at path rather than
// over TCP to the target's host. The target still sets the request path and
// Host header.
func Socket(path string) Option {
	return func(t *Transport) {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		t.dialer.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		}
	}
}

// Identity headers state who the authorized caller is. They are set after the strip,
// from the identity the router verified, which keeps a caller from supplying
// them.
const (
	UserIDHeader   = proxy.IdentityHeaderPrefix + "User-Id"
	SubjectHeader  = proxy.IdentityHeaderPrefix + "Subject"
	EmailHeader    = proxy.IdentityHeaderPrefix + "Email"
	ClientIDHeader = proxy.IdentityHeaderPrefix + "Client-Id"
)

// setIdentity writes the caller's identity onto an outbound request that has
// already been stripped.
func setIdentity(out *http.Request, id auth.Identity) {
	if id.Subject != "" {
		out.Header.Set(SubjectHeader, id.Subject)
	}
	if id.Email != "" {
		out.Header.Set(EmailHeader, id.Email)
	}
	if client, _ := id.Claims["client_id"].(string); client != "" {
		out.Header.Set(ClientIDHeader, client)
	}
}

// New returns a Transport proxying to the upstream MCP endpoint at target.
// Construction never dials. An unreachable upstream surfaces per-request as
// 502.
func New(target *url.URL, logger *slog.Logger, options ...Option) *Transport {
	dialer := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		// SSE responses must not be transparently decompressed: re-encoding
		// would break byte fidelity and buffering would stall the stream.
		DisableCompression: true,
	}

	t := &Transport{
		dialer:          dialer,
		exchangeTimeout: defaultExchangeTimeout,
	}
	for _, option := range options {
		option(t)
	}
	t.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			// SetURL joins the target path with the inbound "/", turning a
			// target of /mcp into /mcp/, which exact-path upstream routers
			// reject. The router already rewrote the request to the endpoint
			// root, so the outbound path is exactly the target's.
			r.Out.URL.Path = target.Path
			r.Out.URL.RawPath = target.RawPath
			// Rewrite drops only the four X-Forwarded headers it knows how to
			// re-set, so the full strip runs here as well as in the router: the
			// no-token-passthrough invariant cannot depend on caller discipline.
			proxy.StripRequest(r.Out)
			if id, ok := auth.IdentityFrom(r.In.Context()); ok {
				if t.forwardUserID && id.Subject != "" {
					r.Out.Header.Set(UserIDHeader, id.UserID())
				}
				if t.forwardIdentity {
					setIdentity(r.Out, id)
				}
			}
			r.Out.Host = target.Host
		},
		// Flush every write immediately so each SSE event reaches the client
		// as soon as the upstream sends it.
		FlushInterval: -1,
		Transport:     dialer,
		ModifyResponse: func(resp *http.Response) error {
			stripResponse(resp.Header)
			if isEventStream(resp.Header) {
				if timer, ok := resp.Request.Context().Value(exchangeTimerKey{}).(*time.Timer); ok {
					timer.Stop()
				}
			}
			return nil
		},
		// A stream cut after its headers went out is reported here and nowhere
		// else, and unset it goes to the standard logger, past the configured
		// level and format.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			cause := context.Cause(r.Context())
			switch {
			case errors.Is(cause, proxy.ErrUpstreamTimeout):
				logger.Error("upstream exchange timed out", "method", r.Method)
				w.WriteHeader(proxy.StatusOf(proxy.ErrUpstreamTimeout))
			case errors.Is(cause, proxy.ErrDraining):
				// Close abandoned the request. The client is still
				// connected and would otherwise receive net/http's
				// implicit 200 with an empty body.
				logger.Warn("request abandoned by shutdown", "method", r.Method)
				w.WriteHeader(proxy.StatusOf(proxy.ErrDraining))
			case r.Context().Err() != nil:
				// The client went away: nothing is wrong with the upstream
				// and there is no one left to answer.
				logger.Debug("request canceled", "cause", cause)
			default:
				logger.Error("upstream proxy error", "err", err, "method", r.Method)
				w.WriteHeader(proxy.StatusOf(proxy.ErrUpstreamUnavailable))
			}
		},
	}
	return t
}

// corsHeaderPrefix names the family that states who may reach an origin
// cross-origin. An upstream's answer would state it for the whole origin.
const corsHeaderPrefix = "Access-Control-"

// stripResponse removes the response headers that would govern the origin
// rather than the upstream that set them. Every upstream, the authorization
// server facade, the metadata documents, and the site answer on one Funnel
// origin, so a cookie one upstream sets is sent back to all of them, and a CORS
// allowance one upstream grants opens the origin to that grantee. The
// authentication challenge is tailgate's alone to issue: a client follows it
// to find the authorization server, and an upstream never authenticates the
// caller, whose token tailgate does not forward.
//
// The list is a denylist because MCP does not enumerate what a server may put
// on a response. An allowlist would drop whatever a legitimate upstream sends
// that nobody thought of, and do it silently, which is the failure a proxy
// carrying an extensible protocol cannot afford.
func stripResponse(header http.Header) {
	header.Del("Set-Cookie")
	header.Del("WWW-Authenticate")
	for name := range header {
		if len(name) >= len(corsHeaderPrefix) && strings.EqualFold(name[:len(corsHeaderPrefix)], corsHeaderPrefix) {
			delete(header, name)
		}
	}
}

// isEventStream reports whether the response is an SSE stream. Media types are
// case-insensitive and may carry parameters, so the header is parsed rather
// than prefix-matched: misreading a stream as a bounded exchange would cut it
// off at the exchange timeout.
func isEventStream(h http.Header) bool {
	// ParseMediaType reports ErrInvalidMediaParameter alongside a media type it
	// parsed successfully, so a stream is still a stream when its parameters
	// are malformed.
	mediaType, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		return false
	}
	return strings.EqualFold(mediaType, "text/event-stream")
}

// ServeHTTP proxies one request. After Shutdown begins it refuses new
// requests with 503 so the listener can drain. Every non-SSE exchange is
// bounded by the exchange timeout; a response identified as SSE runs
// unbounded, per the seam's timeout contract.
func (t *Transport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	inflight, err := t.drain.Enter(r.Context())
	if err != nil {
		status := proxy.StatusOf(err)
		http.Error(w, http.StatusText(status), status)
		return
	}
	defer inflight.Done()

	// Without full duplex an HTTP/1 server closes the request body once the
	// flushed upstream headers go out, failing a body still being forwarded and
	// closing the upstream connection mid-stream. HTTP/2 needs no opt-in.
	_ = http.NewResponseController(w).EnableFullDuplex()

	timer := time.AfterFunc(t.exchangeTimeout, func() { inflight.Cancel(proxy.ErrUpstreamTimeout) })
	defer timer.Stop()

	ctx := context.WithValue(inflight.Context(), exchangeTimerKey{}, timer)
	t.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// Shutdown refuses new requests and waits for in-flight requests, including
// open SSE streams, to finish or ctx to expire. On expiry the remaining
// streams are abandoned to Close.
func (t *Transport) Shutdown(ctx context.Context) error {
	return t.drain.Shutdown(ctx)
}

// Close tears down immediately: every in-flight request's context is
// canceled, which aborts active SSE copies and releases their connections,
// and idle upstream connections are closed.
func (t *Transport) Close() error {
	t.drain.Close()
	t.dialer.CloseIdleConnections()
	return nil
}

var _ proxy.Transport = (*Transport)(nil)
