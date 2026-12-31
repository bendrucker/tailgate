package config

import (
	"errors"
	"fmt"
	"strings"
)

// Admin configures the admin console, a status page with grant revocation
// served only to the tailnet on a port of its own. Without an Admin, tailgate doesn't serve one.
type Admin struct {
	// Port is the tailnet port the console listens on. Funnel never routes
	// it. Any port but node.port works.
	Port int `json:"port"`
	// People are the tailnet logins the console admits. A connection
	// from anyone else, or from a tagged node, is refused.
	People []string `json:"people"`
}

// Admits reports whether login names one of the console's people. Tailnet
// login names compare without regard to case.
func (a *Admin) Admits(login string) bool {
	if a == nil || login == "" {
		return false
	}
	for _, p := range a.People {
		if strings.EqualFold(p, login) {
			return true
		}
	}
	return false
}

func (a *Admin) validate(node Node) error {
	if a == nil {
		return nil
	}
	switch {
	case a.Port < 1 || a.Port > 65535:
		return fmt.Errorf("config: admin.port %d is not a TCP port", a.Port)
	case a.Port == node.Port:
		return fmt.Errorf("config: admin.port %d is node.port, which Funnel serves to the internet: the console needs a port of its own", a.Port)
	case len(a.People) == 0:
		return errors.New("config: admin.people is empty, so the console would admit nobody")
	}
	seen := make(map[string]bool, len(a.People))
	for i, p := range a.People {
		if p == "" || strings.TrimSpace(p) != p {
			return fmt.Errorf("config: admin.people[%d] must be a tailnet login, with no surrounding space", i)
		}
		if seen[strings.ToLower(p)] {
			return fmt.Errorf("config: admin.people[%d] %q is listed twice", i, p)
		}
		seen[strings.ToLower(p)] = true
	}
	return nil
}
