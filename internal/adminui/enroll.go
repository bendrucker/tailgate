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

// Enroller creates enrollment codes once the admin asking has signed with
// their own passkey. *authserver.Server implements it.
type Enroller interface {
	BeginStepUp(admin auth.Identity) (authserver.StepUp, error)
	FinishStepUp(step authserver.StepUp, origin, posted string) error
	CreateEnrollment(email string, replace bool) (string, error)
}

const (
	// stepUpTTL bounds how long a passkey prompt stays answerable.
	stepUpTTL = 5 * time.Minute
	// maxStepUps caps the prompts waiting on an answer.
	maxStepUps = 16
)

// stepUp is an enrollment waiting on the admin's passkey.
type stepUp struct {
	admin   string
	login   string
	replace bool
	step    authserver.StepUp
	expires time.Time
}

// stepUps holds enrollments waiting on a passkey, each answerable once.
type stepUps struct {
	mu      sync.Mutex
	pending map[string]stepUp
}

func (p *stepUps) put(s stepUp) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for id, s := range p.pending {
		if now.After(s.expires) {
			delete(p.pending, id)
		}
	}
	if len(p.pending) >= maxStepUps {
		return "", false
	}
	buf := make([]byte, 32)
	rand.Read(buf)
	id := base64.RawURLEncoding.EncodeToString(buf)
	s.expires = now.Add(stepUpTTL)
	if p.pending == nil {
		p.pending = map[string]stepUp{}
	}
	p.pending[id] = s
	return id, true
}

// take removes and returns the step-up id names, if admin started it and it
// has not expired.
func (p *stepUps) take(id, admin string) (stepUp, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.pending[id]
	if !ok || s.admin != admin {
		return stepUp{}, false
	}
	delete(p.pending, id)
	return s, time.Now().Before(s.expires)
}

func (c console) serveEnrollPage(w http.ResponseWriter, r *http.Request) {
	c.render(w, r, "enroll", view{Users: c.Users(), Login: r.URL.Query().Get("login")})
}

// sameOrigin refuses a form or fetch another site could have sent through an
// admin's browser.
func (c console) sameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != c.Origin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the request did not come from this page"})
		return false
	}
	return true
}

func (c console) serveEnrollBegin(w http.ResponseWriter, r *http.Request) {
	if !c.sameOrigin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tailgate could not read the form"})
		return
	}
	login := r.PostForm.Get("login")
	if login == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name the login to enroll"})
		return
	}
	admin, _ := auth.IdentityFrom(r.Context())
	step, err := c.Enroll.BeginStepUp(admin)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	id, ok := c.stepUps.put(stepUp{admin: admin.Subject, login: login, replace: r.PostForm.Get("replace") == "on", step: step})
	if !ok {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many passkey prompts are waiting: try again in a few minutes"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"request": id, "publicKey": step.Options})
}

func (c console) serveEnrollFinish(w http.ResponseWriter, r *http.Request) {
	if !c.sameOrigin(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tailgate could not read the form"})
		return
	}
	admin, _ := auth.IdentityFrom(r.Context())
	pending, ok := c.stepUps.take(r.PostForm.Get("request"), admin.Subject)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "the passkey prompt expired: start again"})
		return
	}
	if err := c.Enroll.FinishStepUp(pending.step, c.Origin, r.PostForm.Get("credential")); err != nil {
		c.Logger.Warn("admin passkey check failed, so no enrollment code was created", "admin", admin.Email, "email", pending.login, "err", err)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "your passkey did not verify"})
		return
	}
	link, err := c.Enroll.CreateEnrollment(pending.login, pending.replace)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	c.Logger.Warn("enrollment code created from the admin page", "admin", admin.Email, "email", pending.login, "replace", pending.replace)
	writeJSON(w, http.StatusOK, map[string]string{"url": link})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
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
