package config

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"time"
)

// maxSocketPath is the longest Unix-domain socket path every unix tailgate
// targets can dial. sun_path is 104 bytes on macOS, including its terminating
// NUL, and longer elsewhere.
const maxSocketPath = 103

// Transport names the wire protocol tailgate uses to reach an upstream.
const (
	TransportHTTP  = "http"
	TransportStdio = "stdio"
)

// Upstream is one MCP server tailgate fronts, addressed at /mcp/<name>.
type Upstream struct {
	Name      string
	Transport string

	// URL is the endpoint of an HTTP upstream, parsed and known to name an
	// http or https host.
	URL *url.URL
	// ForwardUserID tells the upstream the caller's hashed user ID.
	ForwardUserID bool
	// ForwardIdentity tells the upstream the caller's subject and email, and an
	// HTTP upstream the client too.
	ForwardIdentity bool
	// GrantIdleLifetime is how long a grant for this upstream lasts without a
	// refresh, or zero to take the consent section's.
	GrantIdleLifetime time.Duration
	// Socket is the absolute path of a Unix-domain socket an HTTP upstream
	// listens on, or empty to dial URL's host over TCP. URL still supplies the
	// request path and Host header.
	Socket string

	// Stdio transport.
	Command     string
	Args        []string
	Env         []string
	Dir         string
	MaxChildren int
	// MaxTotalChildren caps live children on a stdio upstream across every
	// identity, where MaxChildren caps one identity's. Zero takes the
	// transport's default.
	MaxTotalChildren int
	IdleTimeout      time.Duration
	// Credential is the user and group a stdio child runs under, or nil when
	// the config names none.
	Credential *Credential
}

// Credential is the user and group a stdio child runs under instead of
// tailgate's own. A child left at tailgate's uid can read the node key out of
// state_dir, read every other upstream's secrets out of the config file, and
// attach to tailgate itself for a live bearer token. Setting one is
// privileged, so a tailgate that cannot change a child's uid fails the spawn
// rather than running the child uncontained.
//
// The pair is present or absent together, which is why it is a type of its own
// rather than two integers whose zero value has to stand for unset: uid 0 is
// the one uid holding every privilege the containment exists to withhold, and
// the file has no way to spell it.
type Credential struct {
	UID int
	GID int
}

// upstream is one entry of the upstreams array as the file spells it, whose
// url, idle_timeout, uid, and gid are parsed into the Upstream a consumer
// holds.
type upstream struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`

	ForwardUserID   bool `json:"forward_user_id,omitempty"`
	ForwardIdentity bool `json:"forward_identity,omitempty"`

	GrantIdleLifetime string `json:"grant_idle_lifetime,omitempty"`

	// HTTP transport.
	URL    string `json:"url,omitempty"`
	Socket string `json:"socket,omitempty"`

	// Stdio transport.
	Command          string   `json:"command,omitempty"`
	Args             []string `json:"args,omitempty"`
	Env              []string `json:"env,omitempty"`
	Dir              string   `json:"dir,omitempty"`
	MaxChildren      int      `json:"max_children,omitempty"`
	MaxTotalChildren int      `json:"max_total_children,omitempty"`
	IdleTimeout      string   `json:"idle_timeout,omitempty"`

	UID int `json:"uid,omitempty"`
	GID int `json:"gid,omitempty"`
}

func (u upstream) parse() (Upstream, error) {
	if u.Name == "" {
		return Upstream{}, errors.New("config: upstream name is required")
	}
	// The name becomes a single path segment of the canonical resource URI,
	// matched byte-for-byte against token audiences and routes. Anything
	// outside this set (slashes, dots, URL metacharacters, uppercase) would
	// mint an aliased, unroutable, or divergently escaped URI.
	if !upstreamName.MatchString(u.Name) {
		return Upstream{}, fmt.Errorf("config: upstream name %q must match %s", u.Name, upstreamName)
	}

	parsed := Upstream{
		Name:            u.Name,
		Transport:       u.Transport,
		ForwardUserID:   u.ForwardUserID,
		ForwardIdentity: u.ForwardIdentity,
	}
	if u.GrantIdleLifetime != "" {
		idle, err := parseGrantIdleLifetime(u.GrantIdleLifetime)
		if err != nil {
			return Upstream{}, fmt.Errorf("config: upstream %q: %w", u.Name, err)
		}
		parsed.GrantIdleLifetime = idle
	}
	switch u.Transport {
	case TransportHTTP:
		target, err := u.endpoint()
		if err != nil {
			return Upstream{}, err
		}
		socket, err := u.socket(target)
		if err != nil {
			return Upstream{}, err
		}
		parsed.URL = target
		parsed.Socket = socket
		if u.UID != 0 || u.GID != 0 {
			return Upstream{}, fmt.Errorf("config: upstream %q: uid and gid apply only to the stdio transport", u.Name)
		}
	case TransportStdio:
		if u.Socket != "" {
			return Upstream{}, fmt.Errorf("config: upstream %q: socket applies only to the http transport", u.Name)
		}
		if u.Command == "" {
			return Upstream{}, fmt.Errorf("config: upstream %q: command is required for stdio transport", u.Name)
		}
		idle, err := u.idle()
		if err != nil {
			return Upstream{}, err
		}
		if err := u.childCaps(); err != nil {
			return Upstream{}, err
		}
		credential, err := u.credential()
		if err != nil {
			return Upstream{}, err
		}
		parsed.Command = u.Command
		parsed.Args = u.Args
		parsed.Env = u.Env
		parsed.Dir = u.Dir
		parsed.MaxChildren = u.MaxChildren
		parsed.MaxTotalChildren = u.MaxTotalChildren
		parsed.IdleTimeout = idle
		parsed.Credential = credential
	default:
		return Upstream{}, fmt.Errorf("config: upstream %q: unknown transport %q", u.Name, u.Transport)
	}
	return parsed, nil
}

// endpoint parses an HTTP upstream's address. Construction never dials, so an
// address no request could ever be built from is the last failure catchable
// before serving, and catching it here rather than at assembly keeps a reload
// from accepting a file it then refuses to serve.
func (u upstream) endpoint() (*url.URL, error) {
	if u.URL == "" {
		return nil, fmt.Errorf("config: upstream %q: url is required for http transport", u.Name)
	}
	target, err := url.Parse(u.URL)
	if err != nil {
		return nil, fmt.Errorf("config: upstream %q: url: %w", u.Name, err)
	}
	if target.Host == "" {
		return nil, fmt.Errorf("config: upstream %q: url %q has no host", u.Name, u.URL)
	}
	switch target.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("config: upstream %q: url %q must be http or https", u.Name, u.URL)
	}
	return target, nil
}

// socket checks the Unix-domain socket an HTTP upstream is reached through. A
// relative path would resolve against whatever directory tailgate was started
// in, and one past sun_path cannot be dialed at all. TLS over a local socket
// buys nothing the filesystem permissions don't already give, so the url must
// be plain http.
func (u upstream) socket(target *url.URL) (string, error) {
	switch {
	case u.Socket == "":
		return "", nil
	case !filepath.IsAbs(u.Socket):
		return "", fmt.Errorf("config: upstream %q: socket %q must be an absolute path", u.Name, u.Socket)
	case len(u.Socket) > maxSocketPath:
		return "", fmt.Errorf("config: upstream %q: socket %q is longer than %d bytes", u.Name, u.Socket, maxSocketPath)
	case target.Scheme != "http":
		return "", fmt.Errorf("config: upstream %q: url %q must be http when socket is set", u.Name, u.URL)
	}
	return u.Socket, nil
}

// DefaultMaxChildren is the per-identity child cap a stdio upstream gets when
// max_children is unset, which is the transport's own default restated here so
// the total can be checked against it at load.
const DefaultMaxChildren = 4

// childCaps checks the upstream's total child cap against the per-identity
// one. A total below what a single caller is allowed would be the real limit
// on every caller while max_children is the one the operator reads.
func (u upstream) childCaps() error {
	if u.MaxTotalChildren == 0 {
		return nil
	}
	perIdentity := u.MaxChildren
	if perIdentity <= 0 {
		perIdentity = DefaultMaxChildren
	}
	if u.MaxTotalChildren < perIdentity {
		return fmt.Errorf("config: upstream %q: max_total_children %d must be at least max_children %d", u.Name, u.MaxTotalChildren, perIdentity)
	}
	return nil
}

func (u upstream) idle() (time.Duration, error) {
	if u.IdleTimeout == "" {
		return 0, nil
	}
	idle, err := time.ParseDuration(u.IdleTimeout)
	if err != nil {
		return 0, fmt.Errorf("config: upstream %q: idle_timeout: %w", u.Name, err)
	}
	return idle, nil
}

// credential reads the uid and gid a stdio child runs under. They are required
// together: a child that keeps tailgate's uid while taking a different group is
// not a boundary, and one that takes a uid while its gid falls through to zero
// runs in the root group.
func (u upstream) credential() (*Credential, error) {
	switch {
	case u.UID == 0 && u.GID == 0:
		return nil, nil //nolint:nilnil // No credential: the child runs as tailgate.
	case u.UID == 0 || u.GID == 0:
		return nil, fmt.Errorf("config: upstream %q: uid and gid must be set together", u.Name)
	case u.UID < 0 || u.GID < 0:
		return nil, fmt.Errorf("config: upstream %q: uid %d and gid %d must be positive", u.Name, u.UID, u.GID)
	case u.UID > math.MaxUint32 || u.GID > math.MaxUint32:
		return nil, fmt.Errorf("config: upstream %q: uid %d and gid %d exceed the range of a uid_t", u.Name, u.UID, u.GID)
	}
	return &Credential{UID: u.UID, GID: u.GID}, nil
}
