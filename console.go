package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/adminui"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/resource"
)

// tailnetListener is an ingress that can also listen on the tailnet alone,
// which the admin console requires.
type tailnetListener interface {
	ListenTailnet(port int) (net.Listener, error)
}

// serveConsole serves the admin console on the tailnet until the returned stop
// runs.
func serveConsole(logger *slog.Logger, in ingress, admin *config.Admin, status consoleStatus, urls *resource.URLs, authServer *authserver.Server, identify authserver.Identify) (func(), error) {
	tailnet, ok := in.Tailnet().(tailnetListener)
	if !ok {
		return nil, adminui.ErrNoListener
	}
	ln, err := tailnet.ListenTailnet(admin.Port)
	if err != nil {
		return nil, err
	}
	server := adminui.Server(adminui.Handler(adminui.Options{
		Identify: identify,
		Admits:   admin.Admits,
		Status:   status.read,
		Users:    status.users,
		Grants:   status.tokens,
		UpstreamOf: func(res string) string {
			return strings.TrimPrefix(res, urls.Origin()+"/mcp/")
		},
		Register: authServer,
		Origin:   consoleOrigin(status.fqdn, admin.Port),
		FQDN:     status.fqdn,
		Logger:   logger,
	}))
	go func() { _ = server.Serve(ln) }()
	logger.Info("admin console listening", "url", consoleOrigin(status.fqdn, admin.Port))
	return func() { _ = server.Close() }, nil
}

// consoleOrigin is the console's origin as a browser spells it, which leaves
// out the default port.
func consoleOrigin(fqdn string, port int) string {
	host := strings.TrimSuffix(fqdn, ".")
	if port == 443 {
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// consoleStatus gathers what the admin console shows from the running process.
type consoleStatus struct {
	fqdn       string
	started    time.Time
	persistent bool
	routes     *reloader
	tokens     *auth.Tokens
	// tailnet lists the tailnet's people, or is nil for an ingress with no
	// tailnet.
	tailnet func(context.Context) ([]auth.Identity, error)
}

// tailnetDirectory is in's list of tailnet people, when it has one.
func tailnetDirectory(in ingress) func(context.Context) ([]auth.Identity, error) {
	if d, ok := in.Tailnet().(interface {
		Users(ctx context.Context) ([]auth.Identity, error)
	}); ok {
		return d.Users
	}
	return nil
}

func (c consoleStatus) read(ctx context.Context) adminui.Status {
	cfg := c.routes.Config()
	status := adminui.Status{
		Version:    version(),
		FQDN:       c.fqdn,
		Port:       cfg.Node.Port,
		Consent:    cfg.Consent.Profile(),
		Started:    c.started,
		Persistent: c.persistent,
	}
	if last := c.routes.LastReload(); last != nil {
		status.Reload = &adminui.Reload{At: last.At}
		if last.Err != nil {
			status.Reload.Err = last.Err.Error()
		}
	}
	for i, check := range adminui.Probe(ctx, cfg.Upstreams) {
		u := cfg.Upstreams[i]
		status.Upstreams = append(status.Upstreams, adminui.Upstream{Name: u.Name, Transport: u.Transport, Target: adminui.Target(u), Check: check})
	}
	return status
}

// statusReport is what `tailgate status` prints: the status page's state and
// the users page's list.
type statusReport struct {
	adminui.Status

	Users []adminui.User `json:"users"`
}

// report is the admin socket's status, which can be asked for before the
// first router is in service.
func (c consoleStatus) report(ctx context.Context) (any, error) {
	if c.routes.Config() == nil {
		return nil, errors.New("tailgate is still starting")
	}
	return statusReport{Status: c.read(ctx), Users: c.users(ctx)}, nil
}

func (c consoleStatus) users(ctx context.Context) []adminui.User {
	consent := c.routes.Config().Consent
	var tailnet []auth.Identity
	// Under the passkey profile only consent.people can sign in, so the
	// tailnet's other people are not users.
	if c.tailnet != nil && consent.Profile() == config.IdentityTailnet {
		tailnet, _ = c.tailnet(ctx)
	}
	return consoleUsers(consent, c.tokens.Holders(), tailnet)
}

// consoleUsers lists everyone consent.people names, then everyone else holding a
// passkey or a grant, then the tailnet's other people.
func consoleUsers(consent config.Consent, holders []auth.Holder, tailnet []auth.Identity) []adminui.User {
	bySubject := make(map[string]auth.Holder, len(holders))
	for _, h := range holders {
		bySubject[h.Subject] = h
	}
	var listed []adminui.User
	for _, p := range consent.People {
		h := bySubject[p.ID]
		delete(bySubject, p.ID)
		listed = append(listed, adminui.User{Subject: p.ID, Login: p.Email, Name: p.Name, Passkeys: h.Passkeys, Grants: h.Grants})
	}
	for _, h := range holders {
		if _, ok := bySubject[h.Subject]; ok {
			listed = append(listed, adminui.User{Subject: h.Subject, Login: h.Email, Name: h.Name, Passkeys: h.Passkeys, Grants: h.Grants})
		}
	}
	for _, id := range tailnet {
		i := slices.IndexFunc(listed, func(u adminui.User) bool { return u.Subject == id.Subject })
		name, _ := id.Claims["name"].(string)
		if i < 0 {
			listed = append(listed, adminui.User{Subject: id.Subject, Login: id.Email, Name: name})
			continue
		}
		// A holder with only passkeys gets its login from the tailnet.
		if listed[i].Login == "" {
			listed[i].Login, listed[i].Name = id.Email, name
		}
	}
	return listed
}

// version is the module version the binary was built at.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	return info.Main.Version
}
