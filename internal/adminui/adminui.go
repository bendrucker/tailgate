// Package adminui serves the admin console: a read-only status page for
// tailgate's operators, served only on a tailnet listener that Funnel never
// routes. A request is refused unless WhoIs resolves its tailnet peer to a
// login admin.people lists.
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
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

//go:embed console.html
var pageFiles embed.FS

//go:embed static
var staticFiles embed.FS

// Status is what the console shows.
type Status struct {
	Version string
	FQDN    string
	Port    int
	Consent string
	Started time.Time
	// Persistent is whether tokens and passkeys are kept on disk.
	Persistent bool
	// Reload is the most recent reload, or nil when none has run.
	Reload    *Reload
	Upstreams []Upstream
	People    []Person
}

// Reload is a reload's outcome. Err is empty when it applied.
type Reload struct {
	At  time.Time
	Err string
}

// Upstream is one configured upstream and whether tailgate can reach it now.
type Upstream struct {
	Name      string
	Transport string
	Target    string
	Check     Check
}

// Person is someone consent knows: listed in consent.people, or holding a
// passkey or a live grant.
type Person struct {
	Subject  string
	Login    string
	Name     string
	Passkeys int
	Grants   int
}

// Options configures the console.
type Options struct {
	// Identify resolves a tailnet peer to the person behind it.
	Identify func(context.Context, netip.AddrPort) (auth.Identity, error)
	// Admits reports whether a tailnet login may use the console.
	Admits func(login string) bool
	// Status reports the state the page shows.
	Status func(context.Context) Status
	Logger *slog.Logger
}

var page = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": ago,
}).ParseFS(pageFiles, "console.html"))

// Handler serves the console.
func Handler(opts Options) http.Handler {
	static, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		viewer, _ := auth.IdentityFrom(r.Context())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data := struct {
			Status

			Viewer auth.Identity
			Now    time.Time
		}{opts.Status(r.Context()), viewer, time.Now()}
		if err := page.ExecuteTemplate(w, "console", data); err != nil {
			opts.Logger.Error("admin console render", "err", err)
		}
	})
	return admit(opts, secure(mux))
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
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return then.Format(time.DateOnly)
}
