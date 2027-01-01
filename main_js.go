package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall/js"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/keychain"
)

// The WASM build runs serve in a browser or Node, with a fake for each thing
// neither has: a tailnet, a keychain, and a network. The page's tailgateServe
// function is every server on that network, the upstream's and the client's.
// Each fake here reports what it was asked and what it answered to the page's
// tailgateEvent function, and so does the logger.

// Example values the fakes answer with.
const (
	demoPerson   = "you@example.com"
	demoSubject  = "1234567890"
	demoPeer     = "100.101.102.103:52000"
	demoInternet = "203.0.113.7:44321"
)

// main serves the config file named by the first argument until the page goes
// away, and sets the page's tailgate object to the calls it can make.
func main() {
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewJSONHandler(logWriter{}, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	if err := runDemo(logger, level); err != nil {
		logger.Error("tailgate exited", "err", err)
		os.Exit(1)
	}
}

func runDemo(logger *slog.Logger, level *slog.LevelVar) error {
	if len(os.Args) < 2 {
		return errors.New("the first argument must be the config file's path")
	}
	path := os.Args[1]
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	level.Set(cfg.LogLevel)

	for _, u := range cfg.Upstreams {
		if err := serveUpstream(u); err != nil {
			return err
		}
	}
	tailnet := &fakeTailnet{fqdn: cfg.Node.FQDN(), conns: make(chan net.Conn), closed: make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	js.Global().Set("tailgate", map[string]any{
		"stop":    js.FuncOf(func(js.Value, []js.Value) any { stop(); return nil }),
		"request": promise(tailnet.request),
		"enroll": promise(func(encoded string) (string, error) {
			var req admin.EnrollRequest
			if err := json.Unmarshal([]byte(encoded), &req); err != nil {
				return "", err
			}
			return admin.Enroll(context.Background(), admin.SocketPath(cfg.Node.StateDir), req)
		}),
	})
	in := funnel{endpoint: tailnet, node: cfg.Node, public: cfg.Ingress, timeout: joinTimeout}
	return serve(ctx, logger, in, tailnet, cfg, options{
		ConfigPath:     path,
		Level:          level,
		OpenAnchor:     func(config.Node) (auth.Anchor, error) { return openAnchor(fakeKeychain{}) },
		ClientMetadata: &http.Client{Transport: pageNetwork{}},
	})
}

// event reports to the page. A page with no tailgateEvent hears nothing.
func event(kind string, fields map[string]any) {
	sink := js.Global().Get("tailgateEvent")
	if sink.Type() != js.TypeFunction {
		return
	}
	fields["kind"] = kind
	sink.Invoke(fields)
}

func faked(fake, call, asked, answered string) {
	event("fake", map[string]any{"fake": fake, "call": call, "asked": asked, "answered": answered})
}

type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	event("log", map[string]any{"line": strings.TrimSpace(string(p))})
	return len(p), nil
}

// promise wraps f as a JS function of one string that returns a promise, since
// a callback that blocked would stop the event loop f is waiting on.
func promise(f func(string) (string, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		arg := args[0].String()
		var executor js.Func
		executor = js.FuncOf(func(_ js.Value, settle []js.Value) any {
			go func() {
				defer executor.Release()
				if out, err := f(arg); err != nil {
					settle[1].Invoke(js.Global().Get("Error").New(err.Error()))
				} else {
					settle[0].Invoke(out)
				}
			}()
			return nil
		})
		return js.Global().Get("Promise").New(executor)
	})
}

// fakeTailnet is the Funnel endpoint and the identity source. The page is on
// both ends of every connection: request opens one, from the tailnet or the
// internet.
type fakeTailnet struct {
	fqdn   string
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (t *fakeTailnet) Up(context.Context) (string, error) {
	faked("Tailscale", "Up", "join the tailnet", t.fqdn)
	return t.fqdn, nil
}

func (t *fakeTailnet) Listen() (net.Listener, error) {
	faked("Tailscale", "ListenFunnel", ":443", "listening")
	return t, nil
}

// Addresses reports a peer for a tailnet connection alone, as Funnel does.
func (t *fakeTailnet) Addresses(c net.Conn) (client netip.Addr, peer netip.AddrPort, hasPeer bool) {
	conn, ok := c.(*fakeConn)
	if !ok {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	if !conn.tailnet {
		return conn.remote.Addr(), netip.AddrPort{}, false
	}
	return conn.remote.Addr(), conn.remote, true
}

func (t *fakeTailnet) StopAccepting() error { return t.Close() }

func (t *fakeTailnet) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func (t *fakeTailnet) Accept() (net.Conn, error) {
	select {
	case c := <-t.conns:
		return c, nil
	case <-t.closed:
		return nil, net.ErrClosed
	}
}

func (t *fakeTailnet) Addr() net.Addr { return &net.TCPAddr{Port: 443} }

func (t *fakeTailnet) Identify(_ context.Context, peer netip.AddrPort) (auth.Identity, error) {
	if peer.String() != demoPeer {
		faked("Tailscale", "WhoIs", peer.String(), "no such peer")
		return auth.Identity{}, &auth.UnidentifiedError{Reason: "no person behind the connection"}
	}
	faked("Tailscale", "WhoIs", peer.String(), demoPerson)
	return auth.Identity{Subject: demoSubject, Email: demoPerson, Claims: map[string]any{"name": "You"}, Origin: auth.Origin{Device: auth.Device{ID: "demo", Name: "your-laptop"}}}, nil
}

func (t *fakeTailnet) Member(_ context.Context, subject string) (bool, error) {
	faked("Tailscale", "Status", "devices of user "+subject, "one device")
	return subject == demoSubject, nil
}

type fakeConn struct {
	net.Conn

	remote  netip.AddrPort
	tailnet bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }

// message is an HTTP request or response as the page exchanges it. URL is set on
// a request the page answers, and Path on one it sends.
type message struct {
	URL string `json:"url,omitempty"`
	// Tailnet puts a request on a tailnet connection rather than Funnel's.
	Tailnet bool `json:"tailnet,omitempty"`
	// Client is the public address an internet request comes from, which the page
	// looks up for its reader. Empty means demoInternet.
	Client  string      `json:"client,omitempty"`
	Method  string      `json:"method,omitempty"`
	Path    string      `json:"path,omitempty"`
	Status  int         `json:"status,omitempty"`
	Headers http.Header `json:"headers"`
	Body    string      `json:"body"`
}

// request sends the page's request over a new connection and answers with the
// response. A redirect is the page's to follow.
func (t *fakeTailnet) request(encoded string) (string, error) {
	var in message
	if err := json.Unmarshal([]byte(encoded), &in); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(context.Background(), in.Method, "http://"+t.fqdn+in.Path, strings.NewReader(in.Body))
	if err != nil {
		return "", err
	}
	for name, values := range in.Headers {
		req.Header[http.CanonicalHeaderKey(name)] = values
	}
	from := netip.MustParseAddrPort(demoInternet)
	if in.Tailnet {
		from = netip.MustParseAddrPort(demoPeer)
	} else if in.Client != "" {
		client, err := netip.ParseAddr(in.Client)
		if err != nil {
			return "", err
		}
		from = netip.AddrPortFrom(client, from.Port())
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		conn := &fakeConn{Conn: remote, remote: from, tailnet: in.Tailnet}
		select {
		case t.conns <- conn:
			return local, nil
		case <-t.closed:
			return nil, net.ErrClosed
		}
	}}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(message{Status: resp.StatusCode, Headers: resp.Header, Body: string(body)})
	return string(out), err
}

// fakeKeychain keeps the token key's item in the page's tailgateKeychain, a Map
// that outlives this run, so the page can restart tailgate as an operator would.
type fakeKeychain struct{}

func (fakeKeychain) Read() ([]byte, error) {
	item := js.Global().Get("tailgateKeychain").Call("get", keychainService)
	if item.IsUndefined() {
		faked("Keychain", "Read", keychainService, "not found")
		return nil, keychain.ErrNotFound
	}
	secret, err := base64.StdEncoding.DecodeString(item.String())
	if err != nil {
		return nil, err
	}
	faked("Keychain", "Read", keychainService, fmt.Sprintf("the key and generation %d", generationOf(secret)))
	return secret, nil
}

func (k fakeKeychain) Add(label string, secret []byte) error {
	faked("Keychain", "Add", label, "a new 32-byte key")
	k.set(secret)
	return nil
}

func (k fakeKeychain) Update(secret []byte) error {
	faked("Keychain", "Update", keychainService, fmt.Sprintf("generation %d", generationOf(secret)))
	k.set(secret)
	return nil
}

func (fakeKeychain) set(secret []byte) {
	js.Global().Get("tailgateKeychain").Call("set", keychainService, base64.StdEncoding.EncodeToString(secret))
}

func generationOf(secret []byte) uint64 {
	return binary.BigEndian.Uint64(secret[auth.AnchorKeySize:])
}

// pageNetwork answers a request with what the page's tailgateServe function
// resolves to.
type pageNetwork struct{}

func (pageNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		defer r.Body.Close()
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	in, err := json.Marshal(message{Method: r.Method, URL: r.URL.String(), Headers: r.Header, Body: string(body)})
	if err != nil {
		return nil, err
	}
	answer, err := await(js.Global().Call("tailgateServe", string(in)))
	if err != nil {
		return nil, err
	}
	var out message
	if err := json.Unmarshal([]byte(answer), &out); err != nil {
		return nil, err
	}
	return &http.Response{
		Status: http.StatusText(out.Status), StatusCode: out.Status, Request: r,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        out.Headers,
		Body:          io.NopCloser(strings.NewReader(out.Body)),
		ContentLength: int64(len(out.Body)),
	}, nil
}

// await blocks the calling goroutine until a promise of a string settles.
func await(promise js.Value) (string, error) {
	resolved, rejected := make(chan string, 1), make(chan string, 1)
	settle := func(c chan string) js.Func {
		return js.FuncOf(func(_ js.Value, args []js.Value) any {
			c <- js.Global().Call("String", args[0]).String()
			return nil
		})
	}
	onResolve, onReject := settle(resolved), settle(rejected)
	defer onResolve.Release()
	defer onReject.Release()
	promise.Call("then", onResolve, onReject)
	select {
	case out := <-resolved:
		return out, nil
	case reason := <-rejected:
		return "", errors.New(reason)
	}
}

// serveUpstream listens at the upstream's own URL, on the loopback Go fakes for
// js, and forwards to the page.
func serveUpstream(u config.Upstream) error {
	if u.URL == nil {
		return fmt.Errorf("upstream %q: only the http transport runs here", u.Name)
	}
	ln, err := net.Listen("tcp", u.URL.Host)
	if err != nil {
		return err
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.SetURL(&url.URL{Scheme: "http", Host: u.URL.Host}) },
		Transport: pageNetwork{},
	}}
	go func() { _ = server.Serve(ln) }()
	return nil
}
