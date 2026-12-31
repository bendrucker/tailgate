// Package adminui serves the admin console, where tailgate's operators check
// status and revoke grants, on a tailnet listener that Funnel never routes. A
// request is refused unless WhoIs resolves its tailnet peer to a login
// admin.people lists.
package adminui

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

//go:embed console.html
var pageFiles embed.FS

//go:embed static
var staticFiles embed.FS

// Status is what the status page shows.
type Status struct {
	Version string    `json:"version"`
	FQDN    string    `json:"fqdn"`
	Port    int       `json:"port"`
	Consent string    `json:"consent"`
	Started time.Time `json:"started"`
	// Persistent is whether tokens and passkeys are kept on disk.
	Persistent bool `json:"persistent"`
	// Reload is the most recent reload, or nil when none has run.
	Reload    *Reload    `json:"reload"`
	Upstreams []Upstream `json:"upstreams"`
}

// Reload is a reload's outcome. Err is empty when it applied.
type Reload struct {
	At  time.Time `json:"at"`
	Err string    `json:"error,omitempty"`
}

// Upstream is one configured upstream and whether tailgate can reach it now.
type Upstream struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Target    string `json:"target"`
	Check     Check  `json:"check"`
}

// User is someone consent knows: listed in consent.people, or holding a
// passkey or an active grant.
type User struct {
	Subject  string `json:"subject"`
	Login    string `json:"login"`
	Name     string `json:"name,omitempty"`
	Passkeys int    `json:"passkeys"`
	Grants   int    `json:"grants"`
}

// Grants lists and revokes a user's grants. *auth.Tokens implements it.
type Grants interface {
	Grants(subject string) []auth.GrantInfo
	RevokeGrant(id string) error
}

// Options configures the console.
type Options struct {
	// Identify resolves a tailnet peer to the person behind it.
	Identify func(context.Context, netip.AddrPort) (auth.Identity, error)
	// Admits reports whether a tailnet login may use the console.
	Admits func(login string) bool
	// Status reports the state the status page shows.
	Status func(context.Context) Status
	// Users lists the users consent knows.
	Users  func(context.Context) []User
	Grants Grants
	// UpstreamOf names the upstream a grant's resource URL belongs to.
	UpstreamOf func(resource string) string
	// Register registers passkeys. Nil leaves enrollment to the CLI.
	Register Registrar
	// Origin is the console's own origin, which a form or a passkey
	// ceremony must come from.
	Origin string
	// FQDN is the node's name, which every page shows.
	FQDN   string
	Logger *slog.Logger
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"ago":  ago,
	"when": when,
	"host": clientHost,
}).ParseFS(pageFiles, "console.html"))

// Handler serves the console.
func Handler(opts Options) http.Handler {
	static, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	c := console{Options: opts, ceremonies: &ceremonies{}}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", c.serveStatus)
	mux.HandleFunc("GET /users/{subject}", c.serveUser)
	mux.HandleFunc("POST /users/{subject}/revoke", c.serveRevoke)
	if opts.Register != nil {
		mux.HandleFunc("POST /users/{subject}/passkeys/sign-in", c.serveSignIn)
		mux.HandleFunc("POST /users/{subject}/passkeys/create", c.serveCreate)
		mux.HandleFunc("POST /users/{subject}/passkeys", c.serveRegister)
	}
	return admit(opts, secure(mux))
}

type console struct {
	Options

	ceremonies *ceremonies
}

// view is what every page renders with.
type view struct {
	Viewer auth.Identity
	FQDN   string
	Now    time.Time
	Status Status
	Users  []User
	User   User
	Grants []GrantRow
	// Register is whether the console registers passkeys.
	Register bool
}

// GrantRow is one active grant on a user's page.
type GrantRow struct {
	auth.GrantInfo

	Upstream string
}

func (c console) render(w http.ResponseWriter, r *http.Request, name string, v view) {
	v.Viewer, _ = auth.IdentityFrom(r.Context())
	v.FQDN = c.FQDN
	v.Register = c.Register != nil
	v.Now = time.Now()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, v); err != nil {
		c.Logger.Error("admin console render", "page", name, "err", err)
	}
}

func (c console) serveStatus(w http.ResponseWriter, r *http.Request) {
	status := c.Status(r.Context())
	c.render(w, r, "status", view{Status: status, Users: c.Users(r.Context())})
}

func (c console) user(ctx context.Context, subject string) (User, bool) {
	for _, u := range c.Users(ctx) {
		if u.Subject == subject {
			return u, true
		}
	}
	return User{}, false
}

func (c console) serveUser(w http.ResponseWriter, r *http.Request) {
	user, ok := c.user(r.Context(), r.PathValue("subject"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	var rows []GrantRow
	for _, g := range c.Grants.Grants(user.Subject) {
		rows = append(rows, GrantRow{GrantInfo: g, Upstream: c.UpstreamOf(g.Resource)})
	}
	c.render(w, r, "user", view{User: user, Grants: rows})
}

// serveRevoke revokes one of a user's grants. The form must come from the
// console's own origin, which keeps another site from submitting it through an
// admin's browser.
func (c console) serveRevoke(w http.ResponseWriter, r *http.Request) {
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != c.Origin {
		http.Error(w, "the form did not come from this page", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "tailgate could not read the form", http.StatusBadRequest)
		return
	}
	subject, id := r.PathValue("subject"), r.PostForm.Get("grant")
	grants := c.Grants.Grants(subject)
	i := slices.IndexFunc(grants, func(g auth.GrantInfo) bool { return g.ID == id })
	if id == "" || i < 0 {
		http.Error(w, "the grant has already expired or been revoked", http.StatusNotFound)
		return
	}
	admin, _ := auth.IdentityFrom(r.Context())
	attrs := []any{"admin", admin.Email, "sub", subject, "client_id", grants[i].ClientID, "resource", grants[i].Resource}
	if err := c.Grants.RevokeGrant(id); err != nil {
		c.Logger.Error("grant revoked by an admin, but the revocation was not saved", append(attrs, "err", err)...)
		http.Error(w, "the grant no longer works, but tailgate could not save the revocation", http.StatusInternalServerError)
		return
	}
	c.Logger.Info("grant revoked by an admin", attrs...)
	http.Redirect(w, r, "/users/"+url.PathEscape(subject), http.StatusSeeOther)
}

func clientHost(clientID string) string {
	parsed, err := url.Parse(clientID)
	if err != nil || parsed.Host == "" {
		return clientID
	}
	return parsed.Host
}

// admit refuses a request unless its tailnet peer resolves to a login the
// console admits.
func admit(opts Options, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "tailgate could not tell which tailnet device is asking", http.StatusForbidden)
			return
		}
		identity, err := opts.Identify(r.Context(), peer)
		if err != nil {
			opts.Logger.Warn("admin console refused an unidentified peer", "peer", peer, "err", err)
			http.Error(w, "tailgate could not tell who is asking", http.StatusForbidden)
			return
		}
		if !opts.Admits(identity.Email) {
			opts.Logger.Warn("admin console refused a login admin.people does not list", "email", identity.Email)
			http.Error(w, identity.Email+" is not in admin.people", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
	})
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// ErrNoListener is returned when the ingress can't listen on the tailnet.
var ErrNoListener = errors.New("adminui: the ingress has no tailnet listener for the admin console")

// Server wraps h with the timeouts a page needs.
func Server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
}

func ago(now, then time.Time) string {
	d := now.Sub(then)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		if m := int(d.Minutes()) % 60; m != 0 {
			return fmt.Sprintf("%dh %dm", int(d.Hours()), m)
		}
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return then.Format(time.DateOnly)
}

// when is how long ago then was, or its date once ago gives one.
func when(now, then time.Time) string {
	if now.Sub(then) < 48*time.Hour {
		return ago(now, then) + " ago"
	}
	return "on " + then.Format(time.DateOnly)
}
