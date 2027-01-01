package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// The identity profiles consent can run under. Each one derives what an
// approval needs, so no combination of settings leaves consent without proof
// of who is approving.
const (
	// IdentityTailnet identifies the person by the tailnet connection their
	// browser arrives on and requires their passkey beside it. Consent is
	// refused to a connection with no tailnet peer.
	IdentityTailnet = "tailnet+passkey"
	// IdentityPasskey identifies the person by a passkey sign-in alone, so
	// consent serves the public internet. People are listed in the config,
	// and a passkey enrolls only with a code from the admin socket.
	IdentityPasskey = "passkey"
)

// DefaultGrantLifetime is how long a grant under IdentityPasskey refreshes
// before the person approves the client again.
const DefaultGrantLifetime = 30 * 24 * time.Hour

// minGrantLifetime is an access token's own lifetime, which a shorter grant
// would not cut.
const minGrantLifetime = time.Hour

// DefaultGrantIdleLifetime is how long a grant lasts without a refresh. It is
// also the longest that can be configured, since the token store's record of
// rotated refresh tokens is sized for it.
const DefaultGrantIdleLifetime = 30 * 24 * time.Hour

// minGrantIdleLifetime leaves a client that refreshes only once its access
// token has expired an hour to do it in.
const minGrantIdleLifetime = 2 * time.Hour

// Consent configures who may approve a client and how they prove it.
type Consent struct {
	// Identity names the profile. Empty is IdentityTailnet.
	Identity string `json:"identity,omitempty"`
	// People are the people who can sign in under IdentityPasskey, where no
	// tailnet names them.
	People []Person `json:"people,omitempty"`
	// GrantLifetime overrides DefaultGrantLifetime, as a Go duration.
	GrantLifetime string `json:"grant_lifetime,omitempty"`
	// GrantIdleLifetime overrides DefaultGrantIdleLifetime, as a Go duration.
	// An upstream's own setting overrides it in turn.
	GrantIdleLifetime string `json:"grant_idle_lifetime,omitempty"`
}

// Person is someone who can sign in under IdentityPasskey. ID becomes the
// token's sub. Setting it to the person's tailnet user ID keeps their grants
// and any policy rule keyed on that sub.
type Person struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Profile is the identity profile, with the default filled in.
func (c Consent) Profile() string {
	if c.Identity == "" {
		return IdentityTailnet
	}
	return c.Identity
}

// Lifetime is how long after approval a grant can be refreshed, or zero under
// IdentityTailnet, where tailnet membership ends a grant instead.
func (c Consent) Lifetime() (time.Duration, error) {
	if c.Profile() == IdentityTailnet {
		if c.GrantLifetime != "" {
			return 0, errors.New("config: consent.grant_lifetime is only read under consent.identity \"passkey\": under \"tailnet+passkey\" a grant lasts while the person is on the tailnet")
		}
		return 0, nil
	}
	if c.GrantLifetime == "" {
		return DefaultGrantLifetime, nil
	}
	lifetime, err := time.ParseDuration(c.GrantLifetime)
	if err != nil {
		return 0, fmt.Errorf("config: consent.grant_lifetime: %w", err)
	}
	if lifetime < minGrantLifetime {
		return 0, fmt.Errorf("config: consent.grant_lifetime %q is shorter than %s, the life of an access token", c.GrantLifetime, minGrantLifetime)
	}
	return lifetime, nil
}

// IdleLifetime is how long a grant lasts without a refresh, on an upstream
// without its own limit.
func (c Consent) IdleLifetime() (time.Duration, error) {
	if c.GrantIdleLifetime == "" {
		return DefaultGrantIdleLifetime, nil
	}
	idle, err := parseGrantIdleLifetime(c.GrantIdleLifetime)
	if err != nil {
		return 0, fmt.Errorf("config: consent.%w", err)
	}
	return idle, nil
}

// parseGrantIdleLifetime reads a grant_idle_lifetime. Its errors start with the
// key, for the caller to say whose it is.
func parseGrantIdleLifetime(raw string) (time.Duration, error) {
	idle, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("grant_idle_lifetime: %w", err)
	}
	if idle < minGrantIdleLifetime || idle > DefaultGrantIdleLifetime {
		return 0, fmt.Errorf("grant_idle_lifetime %q is not between %s and %s", raw, minGrantIdleLifetime, DefaultGrantIdleLifetime)
	}
	return idle, nil
}

func (c Consent) validate(node Node) error {
	if _, err := c.IdleLifetime(); err != nil {
		return err
	}
	switch c.Profile() {
	case IdentityTailnet:
		if len(c.People) > 0 {
			return errors.New("config: consent.people is only read under consent.identity \"passkey\": the tailnet names each person under \"tailnet+passkey\"")
		}
		_, err := c.Lifetime()
		return err
	case IdentityPasskey:
	default:
		return fmt.Errorf("config: consent.identity %q is not one of %q, %q", c.Identity, IdentityTailnet, IdentityPasskey)
	}
	// A passkey enrolls only through a code from the admin socket, which
	// lives in state_dir. Without one, nobody could ever approve a client.
	if node.StateDir == "" {
		return errors.New("config: consent.identity \"passkey\" needs node.state_dir, where the admin socket that creates enrollment codes lives")
	}
	if len(c.People) == 0 {
		return errors.New("config: consent.identity \"passkey\" needs at least one entry in consent.people")
	}
	ids := make(map[string]bool, len(c.People))
	emails := make(map[string]bool, len(c.People))
	for i, p := range c.People {
		switch {
		case p.ID == "" || strings.TrimSpace(p.ID) != p.ID:
			return fmt.Errorf("config: consent.people[%d].id must be set, with no surrounding space", i)
		case p.Email == "" || strings.TrimSpace(p.Email) != p.Email:
			return fmt.Errorf("config: consent.people[%d].email must be set, with no surrounding space", i)
		case ids[p.ID]:
			return fmt.Errorf("config: consent.people[%d].id %q is listed twice", i, p.ID)
		case emails[strings.ToLower(p.Email)]:
			return fmt.Errorf("config: consent.people[%d].email %q is listed twice", i, p.Email)
		}
		ids[p.ID] = true
		emails[strings.ToLower(p.Email)] = true
	}
	_, err := c.Lifetime()
	return err
}
