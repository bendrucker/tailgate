// Package authserver is tailgate's OAuth authorization server.
//
// tailgate issues the tokens its own resources accept. A client identifies
// itself with a Client ID Metadata Document, so there is no client registry
// and no secret: the client is public, proves its request with PKCE, and is
// bound to the redirect URIs its own origin publishes. The approval itself is
// signed with the person's passkey. Beyond the opaque tokens auth.Tokens
// mints, the only credential here is that passkey's public key.
//
// # Identifying the Person
//
// A consent profile, chosen once in New, says who is asking. The tailnet
// profile resolves the tailnet connection a browser arrives on with WhoIs. The
// Funnel listener serves tailnet peers alongside public traffic, and the
// router marks a Funnel connection so it never carries a peer address: its
// own remote address is the Tailscale ingress relay, and resolving that would
// name the relay as the person. A browser on the public internet gets a page
// saying to open the same URL from a tailnet device. The passkey profile
// resolves a session that a passkey sign-in started, for one of the people
// configured. The token endpoint and the metadata are public under both,
// since the client's backend needs no identity of its own.
//
// # Discovery
//
// The RFC 8414 metadata names tailgate's own origin as the issuer and
// advertises CIMD support, no client authentication, S256, and the iss
// parameter on every authorization response. A client that follows RFC 9728
// discovery from a 401 and a client that assumes the authorization server
// shares the MCP server's origin both land here.
package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/cimd"
	"github.com/bendrucker/tailgate/internal/resource"
)

// Paths the server serves, all on tailgate's origin.
const (
	// MetadataPath is the RFC 8414 authorization-server metadata location.
	MetadataPath = "/.well-known/oauth-authorization-server"
	// AuthorizePath is the authorization endpoint: the consent page on GET,
	// the decision on POST.
	AuthorizePath = "/authorize"
	TokenPath     = "/token"
	// PasskeyFailurePath is where the consent page reports a passkey
	// ceremony that failed in the browser.
	PasskeyFailurePath = "/authorize/passkey-failure"

	// upstreamPathPrefix is where each upstream's resource lives. A client
	// handed a resource URL may look for the authorization-server metadata at
	// the RFC 8414 path-suffixed location under it, which resolves here to
	// the same document.
	upstreamPathPrefix = "/mcp/"

	// maxFormBytes bounds a token or consent request body. Both are a few
	// short form fields.
	maxFormBytes = 64 << 10
)

const (
	// pendingTTL is how long a rendered consent page can be answered.
	pendingTTL = 10 * time.Minute
	// codeTTL is how long an authorization code can be redeemed. RFC 6749
	// section 4.1.2 recommends at most ten minutes.
	codeTTL = 5 * time.Minute
	// redeemedTTL is how long a redeemed code is remembered, so a replay
	// within it revokes what the first redemption issued.
	redeemedTTL = time.Hour

	maxPending  = 1024
	maxCodes    = 4096
	maxRedeemed = 4096

	// maxPendingPerSubject bounds the consent pages one person has open. A
	// GET to /authorize is authenticated by where it comes from, so any page
	// in a person's browser can open one in their name, and without the bound
	// one person's browser could fill the table for everyone. A person
	// answers one page at a time, so a handful covers every honest use.
	maxPendingPerSubject = 8
)

// Identify resolves a tailnet peer address to the person behind it. A refusal
// to name one is an [*auth.UnidentifiedError], and any other error is a failed
// lookup. (*tsnetserver.Server).Identify implements it.
type Identify func(ctx context.Context, peer netip.AddrPort) (auth.Identity, error)

// Member reports whether the person Identify gave subject to is still on the
// tailnet. An error means the tailnet could not answer, which says nothing
// about the person. (*tsnetserver.Server).Member implements it.
type Member func(ctx context.Context, subject string) (bool, error)

// Options configures [New].
type Options struct {
	// Resources mints the origin every endpoint lives on and the canonical
	// resource URL each upstream's tokens are issued for.
	Resources *resource.URLs
	// HasUpstream reports whether a name is a configured upstream, which a
	// resource parameter must name. It is consulted per request, since the
	// upstream set changes under a configuration reload while the server,
	// which holds every live token, does not.
	HasUpstream func(name string) bool
	// Authorize evaluates policy, which consent consults so it never issues a
	// token no rule lets reach its upstream. Like HasUpstream it is consulted
	// per request, since a reload replaces the policy.
	Authorize func(id auth.Identity, upstream string) auth.Decision
	// Tokens issues the access and refresh tokens.
	Tokens *auth.Tokens
	// Identify resolves the person behind a tailnet connection.
	Identify Identify
	// Member reports whether a person is still on the tailnet, which every
	// refresh asks.
	Member Member
	// Clients resolves client IDs to their metadata documents.
	Clients *cimd.Fetcher
	// Logger receives authorization events. Nil uses slog.Default.
	Logger *slog.Logger
	// Clock drives every lifetime. Nil uses time.Now.
	Clock func() time.Time
	// FirstUseEnrollment lets a person with no passkey enroll one on their
	// first approval. Off, a passkey is enrolled only with a code from
	// CreateEnrollment, which is how a deployment with an admin socket runs.
	FirstUseEnrollment bool
	// People selects the passkey profile when set: these are the only people
	// who can sign in, a passkey sign-in identifies them in place of the
	// tailnet, and Identify and Member are not consulted.
	People []auth.Identity
}

// Server is the authorization server. It is safe for concurrent use.
type Server struct {
	origin      string
	passkeys    ceremonies
	resources   *resource.URLs
	hasUpstream func(name string) bool
	authorize   func(id auth.Identity, upstream string) auth.Decision
	tokens      *auth.Tokens
	profile     consentProfile
	clients     *cimd.Fetcher
	logger      *slog.Logger
	now         func() time.Time
	document    []byte
	firstUse    bool

	pending *table[pendingAuthorization]
	codes   *table[authorizationCode]
	// enrollments are the enrollment codes the operator created, and
	// ceremonies the registration ceremonies an enroll page started with one.
	enrollments *table[enrollment]
	ceremonies  *table[enrollCeremony]
	// signIns are the challenges sign-in pages are waiting to have signed,
	// and sessions the people who signed in.
	signIns  *table[ceremony]
	sessions *table[session]
	// redeemed maps a redeemed code to what it was bound to and the grant it
	// was redeemed for, so a replay can be checked and can revoke the grant
	// without the table holding its tokens.
	redeemed *table[redeemedCode]
	// redeeming makes taking a code and recording its redemption one step.
	redeeming sync.Mutex
}

// metadata is the RFC 8414 document.
type metadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ResourceIndicatorsSupported       bool     `json:"resource_indicators_supported"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported"`
	ResponseIssParameterSupported     bool     `json:"authorization_response_iss_parameter_supported"`
}

// New builds a Server. It fails on a missing collaborator, since each
// one is what makes an endpoint safe to serve.
func New(opts Options) (*Server, error) {
	switch {
	case opts.Resources == nil:
		return nil, errors.New("authserver: nil resource URLs")
	case opts.Tokens == nil:
		return nil, errors.New("authserver: nil token store")
	case opts.Identify == nil && len(opts.People) == 0:
		return nil, errors.New("authserver: nil identify")
	case opts.Member == nil && len(opts.People) == 0:
		return nil, errors.New("authserver: nil membership check")
	case len(opts.People) > 0 && opts.FirstUseEnrollment:
		return nil, errors.New("authserver: the passkey profile enrolls only with codes")
	case opts.Clients == nil:
		return nil, errors.New("authserver: nil client fetcher")
	case opts.HasUpstream == nil:
		return nil, errors.New("authserver: nil upstream check")
	case opts.Authorize == nil:
		return nil, errors.New("authserver: nil policy check")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	now := opts.Clock
	if now == nil {
		now = time.Now
	}

	origin := opts.Resources.Origin()
	document, err := json.Marshal(metadata{
		Issuer:                            origin,
		AuthorizationEndpoint:             origin + AuthorizePath,
		TokenEndpoint:                     origin + TokenPath,
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ResourceIndicatorsSupported:       true,
		ClientIDMetadataDocumentSupported: true,
		ResponseIssParameterSupported:     true,
	})
	if err != nil {
		return nil, fmt.Errorf("authserver: encode metadata: %w", err)
	}

	rp, err := newRelyingParty(origin)
	if err != nil {
		return nil, fmt.Errorf("authserver: passkey relying party: %w", err)
	}

	s := &Server{
		origin:      origin,
		passkeys:    ceremonies{rp: rp, tokens: opts.Tokens},
		resources:   opts.Resources,
		hasUpstream: opts.HasUpstream,
		authorize:   opts.Authorize,
		tokens:      opts.Tokens,
		clients:     opts.Clients,
		logger:      logger,
		now:         now,
		document:    document,
		firstUse:    opts.FirstUseEnrollment,
		signIns:     newTable[ceremony](maxPending, pendingTTL, now),
		sessions:    newTable[session](maxSessions, sessionTTL, now),
		enrollments: newTable[enrollment](maxEnrollments, enrollmentTTL, now),
		ceremonies:  newTable[enrollCeremony](maxPending, pendingTTL, now),
		pending:     newTable[pendingAuthorization](maxPending, pendingTTL, now),
		codes:       newTable[authorizationCode](maxCodes, codeTTL, now),
		redeemed:    newTable[redeemedCode](maxRedeemed, redeemedTTL, now),
	}
	if len(opts.People) > 0 {
		s.profile = passkeyProfile{configured: opts.People, sessions: s.sessions, enrollments: s.enrollments}
	} else {
		s.profile = tailnetProfile{resolve: opts.Identify, member: opts.Member, logger: logger}
	}
	return s, nil
}

// Handles reports whether path is one of the authorization server's endpoints.
func (s *Server) Handles(path string) bool {
	switch path {
	case AuthorizePath, PasskeyFailurePath, TokenPath, GrantsPath, EnrollPath, MetadataPath:
		return true
	case SignInPath:
		return len(s.profile.people()) > 0
	}
	name, ok := strings.CutPrefix(path, MetadataPath+upstreamPathPrefix)
	return ok && s.hasUpstream(name)
}

// ServeHTTP dispatches by path. A path whose escaped form differs from its
// decoded one is refused, since Handles matched on the decoded form and the
// two must agree for the match to mean anything.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case AuthorizePath:
		s.serveAuthorize(w, r)
	case PasskeyFailurePath:
		s.servePasskeyFailure(w, r)
	case TokenPath:
		s.serveToken(w, r)
	case GrantsPath:
		s.serveGrants(w, r)
	case EnrollPath:
		s.serveEnroll(w, r)
	case SignInPath:
		s.serveSignIn(w, r)
	default:
		if s.Handles(r.URL.Path) {
			s.serveMetadata(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) serveMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.document)))
	w.Write(s.document)
}

// upstreamFor maps a resource parameter to the upstream it names. The prefix
// cut only picks the candidate: the check is the exact comparison against
// that upstream's canonical resource URL, since every resource string the
// system issues comes from resource.URLs and nothing is normalized here.
func (s *Server) upstreamFor(resourceURL string) (string, bool) {
	name, ok := strings.CutPrefix(resourceURL, s.origin+upstreamPathPrefix)
	if !ok || !s.hasUpstream(name) || s.resources.ResourceURL(name) != resourceURL {
		return "", false
	}
	return name, true
}

// writeOAuthError answers 400 with the RFC 6749 section 5.2 error object.
func (s *Server) writeOAuthError(w http.ResponseWriter, code, description string) {
	s.writeOAuthStatus(w, http.StatusBadRequest, code, description)
}

func (s *Server) writeOAuthStatus(w http.ResponseWriter, status int, code, description string) {
	payload, err := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}{Error: code, Description: description})
	if err != nil {
		s.logger.Error("encoding oauth error", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	noStore(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	w.Write(payload)
}

// noStore marks a response that carries a token, a code, or a consent form
// as uncacheable, per RFC 6749 section 5.1.
func noStore(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

// logValue strips line breaks from a value a client chose, such as its
// client_id or the resource it named, before it is logged. tailgate's JSON
// handler escapes them anyway; stripping keeps the record one readable line
// under any handler, so no client can make a log entry look like two.
func logValue(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

// logError is logValue for an error that may quote what the client sent,
// such as a client_id that failed to fetch or a passkey response that did not
// verify.
func logError(err error) string {
	return logValue(err.Error())
}
