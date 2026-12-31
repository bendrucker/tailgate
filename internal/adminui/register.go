package adminui

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/authserver"
)

// Registrar registers a passkey for a user once the admin asking has signed
// with their own. *authserver.Server implements it.
type Registrar interface {
	BeginStepUp(admin auth.Identity) (authserver.StepUp, error)
	BeginRegistration(step authserver.StepUp, origin, posted string, user auth.Identity, replace bool) (authserver.Registration, error)
	FinishRegistration(reg authserver.Registration, origin, posted string) error
}

const (
	// ceremonyTTL bounds how long a passkey prompt can be answered.
	ceremonyTTL = 5 * time.Minute
	// maxCeremonies caps the prompts waiting on an answer.
	maxCeremonies = 16
)

// ceremony is a registration waiting on a passkey: first the admin's
// signature, then the user's new passkey.
type ceremony struct {
	admin   string
	subject string
	step    *authserver.StepUp
	reg     *authserver.Registration
	expires time.Time
}

// ceremonies holds registrations in progress, each step answerable once.
type ceremonies struct {
	mu      sync.Mutex
	pending map[string]ceremony
}

func (p *ceremonies) put(c ceremony) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for id, c := range p.pending {
		if now.After(c.expires) {
			delete(p.pending, id)
		}
	}
	if len(p.pending) >= maxCeremonies {
		return "", false
	}
	buf := make([]byte, 32)
	rand.Read(buf)
	id := base64.RawURLEncoding.EncodeToString(buf)
	c.expires = now.Add(ceremonyTTL)
	if p.pending == nil {
		p.pending = map[string]ceremony{}
	}
	p.pending[id] = c
	return id, true
}

// take removes and returns the ceremony id names, if admin started it for
// subject and it has not expired.
func (p *ceremonies) take(id, admin, subject string) (ceremony, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.pending[id]
	if !ok || c.admin != admin || c.subject != subject {
		return ceremony{}, false
	}
	delete(p.pending, id)
	return c, time.Now().Before(c.expires)
}

// sameOrigin refuses a form or fetch another site could have sent through an
// admin's browser.
func (c console) sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && origins[0] == c.Origin
}

// passkeyRequest reads a registration step's form, answering for it when the
// request is refused.
func (c console) passkeyRequest(w http.ResponseWriter, r *http.Request) (admin auth.Identity, user User, ok bool) {
	if !c.sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, "the request did not come from this page")
		return admin, user, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, "tailgate could not read the form")
		return admin, user, false
	}
	user, found := c.user(r.Context(), r.PathValue("subject"))
	if !found || user.Login == "" {
		writeJSON(w, http.StatusNotFound, "tailgate does not know this user's login")
		return admin, user, false
	}
	admin, _ = auth.IdentityFrom(r.Context())
	return admin, user, true
}

// serveSignIn starts a registration by asking the admin for their own passkey.
func (c console) serveSignIn(w http.ResponseWriter, r *http.Request) {
	admin, user, ok := c.passkeyRequest(w, r)
	if !ok {
		return
	}
	step, err := c.Register.BeginStepUp(admin)
	if err != nil {
		writeJSON(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := c.ceremonies.put(ceremony{admin: admin.Subject, subject: user.Subject, step: &step})
	if !ok {
		writeJSON(w, http.StatusTooManyRequests, "too many passkey prompts are waiting: try again in a few minutes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": id, "publicKey": step.Options})
}

// serveCreate checks the admin's signature and asks for the user's new
// passkey.
func (c console) serveCreate(w http.ResponseWriter, r *http.Request) {
	admin, user, ok := c.passkeyRequest(w, r)
	if !ok {
		return
	}
	pending, ok := c.ceremonies.take(r.PostForm.Get("request"), admin.Subject, user.Subject)
	if !ok || pending.step == nil {
		writeJSON(w, http.StatusNotFound, "the passkey prompt expired: start again")
		return
	}
	identity := auth.Identity{Subject: user.Subject, Email: user.Login, Claims: map[string]any{"name": user.Name}}
	reg, err := c.Register.BeginRegistration(*pending.step, c.Origin, r.PostForm.Get("credential"), identity, r.PostForm.Get("replace") == "on")
	if err != nil {
		c.Logger.Warn("refusing a passkey registration from the admin page", "admin", admin.Email, "sub", user.Subject, "err", err)
		writeJSON(w, http.StatusForbidden, "your passkey did not verify")
		return
	}
	id, ok := c.ceremonies.put(ceremony{admin: admin.Subject, subject: user.Subject, reg: &reg})
	if !ok {
		writeJSON(w, http.StatusTooManyRequests, "too many passkey prompts are waiting: try again in a few minutes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": id, "publicKey": reg.Options})
}

// serveRegister enrolls the user's new passkey.
func (c console) serveRegister(w http.ResponseWriter, r *http.Request) {
	admin, user, ok := c.passkeyRequest(w, r)
	if !ok {
		return
	}
	pending, ok := c.ceremonies.take(r.PostForm.Get("request"), admin.Subject, user.Subject)
	if !ok || pending.reg == nil {
		writeJSON(w, http.StatusNotFound, "the passkey prompt expired: start again")
		return
	}
	if err := c.Register.FinishRegistration(*pending.reg, c.Origin, r.PostForm.Get("credential")); err != nil {
		c.Logger.Warn("refusing a passkey registration from the admin page", "admin", admin.Email, "sub", user.Subject, "err", err)
		writeJSON(w, http.StatusBadRequest, "tailgate could not register this passkey")
		return
	}
	c.Logger.Warn("passkey registered from the admin page", "admin", admin.Email, "sub", user.Subject, "email", user.Login)
	w.WriteHeader(http.StatusNoContent)
}

// writeJSON answers body as JSON, or a string as {"error": body}.
func writeJSON(w http.ResponseWriter, status int, body any) {
	if message, ok := body.(string); ok {
		body = map[string]string{"error": message}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}
