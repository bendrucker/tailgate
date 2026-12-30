package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// The ways tailgate is reached from the internet.
const (
	// IngressFunnel serves through Tailscale Funnel on the embedded node.
	IngressFunnel = "funnel"
	// IngressTLS terminates TLS on a local port, behind a port forward or a
	// TCP relay that passes TLS through. There is no tailnet node.
	IngressTLS = "tls"
)

// Ingress configures how tailgate is reached.
type Ingress struct {
	// Mode names the ingress. Empty is IngressFunnel.
	Mode string `json:"mode,omitempty"`
	// PublicURL is the origin clients reach tailgate at. Under IngressTLS it
	// is the issuer, every resource URI, the allowed browser origin, the
	// passkey relying party, and the only Host a request may name. Under
	// IngressFunnel it is optional and must match the node's name.
	PublicURL string `json:"public_url,omitempty"`
	// Listen is the local address IngressTLS binds, such as ":443".
	Listen string `json:"listen,omitempty"`
	// CertFile and KeyFile are a PEM certificate chain and key for the public
	// host, which tailgate reads again when the certificate file changes.
	// Without them, tailgate obtains a certificate from Let's Encrypt with
	// the TLS-ALPN-01 challenge, cached in node.state_dir.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	// ACMEEmail is the contact Let's Encrypt gets for the account, optional.
	ACMEEmail string `json:"acme_email,omitempty"`
	// ProxyProtocol lists the relays, as addresses or prefixes, that send a
	// PROXY protocol v2 header naming the client. A connection from one of
	// them must start with the header, and one from anywhere else is taken
	// as the client itself.
	ProxyProtocol []string `json:"proxy_protocol,omitempty"`
}

// ModeName is the ingress mode, with the default filled in.
func (i Ingress) ModeName() string {
	if i.Mode == "" {
		return IngressFunnel
	}
	return i.Mode
}

// Public parses PublicURL into its host and port. It is valid once the config
// has loaded, and reports false when no public URL is set.
func (i Ingress) Public() (host string, port int, ok bool) {
	if i.PublicURL == "" {
		return "", 0, false
	}
	host, port, err := parsePublicURL(i.PublicURL)
	return host, port, err == nil
}

// Relays parses ProxyProtocol into prefixes. It is valid once the config has
// loaded.
func (i Ingress) Relays() []netip.Prefix {
	relays := make([]netip.Prefix, 0, len(i.ProxyProtocol))
	for _, entry := range i.ProxyProtocol {
		if prefix, err := parseRelay(entry); err == nil {
			relays = append(relays, prefix)
		}
	}
	return relays
}

func (i Ingress) validate(node Node, consent Consent) error {
	switch i.ModeName() {
	case IngressFunnel:
		return i.validateFunnel(node)
	case IngressTLS:
		return i.validateTLS(node, consent)
	default:
		return fmt.Errorf("config: ingress.mode %q is not one of %q, %q", i.Mode, IngressFunnel, IngressTLS)
	}
}

func (i Ingress) validateFunnel(node Node) error {
	for key, value := range map[string]bool{
		"listen":         i.Listen != "",
		"cert_file":      i.CertFile != "",
		"key_file":       i.KeyFile != "",
		"acme_email":     i.ACMEEmail != "",
		"proxy_protocol": len(i.ProxyProtocol) > 0,
	} {
		if value {
			return fmt.Errorf("config: ingress.%s applies only to ingress.mode %q: Funnel serves on the tailnet node", key, IngressTLS)
		}
	}
	if err := node.validateTailnet(); err != nil {
		return err
	}
	if i.PublicURL == "" {
		return nil
	}
	_, port, err := parsePublicURL(i.PublicURL)
	if err != nil {
		return err
	}
	if port != node.Port {
		return fmt.Errorf("config: ingress.public_url names port %d, but Funnel serves node.port %d", port, node.Port)
	}
	return nil
}

func (i Ingress) validateTLS(node Node, consent Consent) error {
	// Consent under the tailnet profile needs a tailnet peer, and nothing
	// arrives from one here, so nobody could ever approve a client.
	if consent.Profile() != IdentityPasskey {
		return fmt.Errorf("config: ingress.mode %q needs consent.identity %q: no connection arrives from a tailnet peer", IngressTLS, IdentityPasskey)
	}
	for key, set := range map[string]bool{
		"hostname": node.Hostname != "",
		"port":     node.Port != 0,
		"tailnet":  node.Tailnet != "",
		"tags":     len(node.Tags) > 0,
	} {
		if set {
			return fmt.Errorf("config: node.%s configures the tailnet node, which ingress.mode %q does not join", key, IngressTLS)
		}
	}
	if i.PublicURL == "" {
		return fmt.Errorf("config: ingress.mode %q needs ingress.public_url", IngressTLS)
	}
	if _, _, err := parsePublicURL(i.PublicURL); err != nil {
		return err
	}
	if _, _, err := net.SplitHostPort(i.Listen); err != nil {
		return fmt.Errorf("config: ingress.listen %q must be a host:port to bind, such as \":443\": %w", i.Listen, err)
	}
	if (i.CertFile == "") != (i.KeyFile == "") {
		return errors.New("config: ingress.cert_file and ingress.key_file go together")
	}
	if i.CertFile != "" && i.ACMEEmail != "" {
		return errors.New("config: ingress.acme_email applies only without ingress.cert_file, when tailgate obtains its own certificate")
	}
	for _, entry := range i.ProxyProtocol {
		if _, err := parseRelay(entry); err != nil {
			return err
		}
	}
	return nil
}

// parsePublicURL accepts an https origin and nothing more: the issuer and
// every resource URI are built from it, so a path, query, or credentials
// would mint URIs no client was configured with.
func parsePublicURL(raw string) (string, int, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, fmt.Errorf("config: ingress.public_url: %w", err)
	}
	switch {
	case u.Scheme != "https":
		return "", 0, fmt.Errorf("config: ingress.public_url %q must be https", raw)
	case u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return "", 0, fmt.Errorf("config: ingress.public_url %q must be an origin, such as https://mcp.example.com", raw)
	case u.Path != "" && u.Path != "/":
		return "", 0, fmt.Errorf("config: ingress.public_url %q must have no path", raw)
	}
	port := 443
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p {
			return "", 0, fmt.Errorf("config: ingress.public_url %q names an invalid port", raw)
		}
	}
	return strings.ToLower(u.Hostname()), port, nil
}

// parseRelay reads a proxy_protocol entry, a bare address or a prefix.
func parseRelay(entry string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(entry); err == nil {
		return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("config: ingress.proxy_protocol entry %q is neither an address nor a prefix", entry)
	}
	return prefix.Masked(), nil
}
