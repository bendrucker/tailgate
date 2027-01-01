package authserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
)

// consentProfile is how consent identifies the person asking, chosen once by
// [New]: tailnetProfile resolves the tailnet peer a connection came from, and
// passkeyProfile resolves a session started by a passkey sign-in.
type consentProfile interface {
	// admits reports whether a request could identify anyone at all, checked
	// before any work is done on it.
	admits(r *http.Request) bool
	// identify names the person a request comes from. It refuses with
	// errNoPeer when the connection names nobody, errSignIn when the person
	// must sign in first, or an error safe to show them.
	identify(r *http.Request) (auth.Identity, error)
	// viewer is who the enroll page greets before its code is read, or nobody.
	viewer(r *http.Request) (auth.Identity, error)
	// enrollee is the person a request redeeming code enrolls a passkey for.
	enrollee(r *http.Request, code string) (auth.Identity, error)
	// enrollable refuses an enrollment code for someone the profile could
	// never identify.
	enrollable(email string) error
	// people are who can sign in with a discoverable passkey, none when the
	// connection identifies people.
	people() []auth.Identity
	// present reports whether the person who approved a grant can still be
	// vouched for. An error means it could not be settled.
	present(ctx context.Context, subject string) (bool, error)
}

// errNoPeer is a request under the tailnet profile from no tailnet peer, such
// as one over Funnel.
var errNoPeer = errors.New("open this page from a device on the tailnet")

// errSignIn is a request under the passkey profile with no live session.
var errSignIn = errors.New("sign in with your passkey first")

// memberTimeout bounds the membership lookup a refresh waits on.
const memberTimeout = 5 * time.Second

// tailnetProfile identifies the person by the tailnet peer their browser
// connects from.
type tailnetProfile struct {
	resolve Identify
	member  Member
	logger  *slog.Logger
}

func (p tailnetProfile) admits(r *http.Request) bool {
	return auth.PeerAddrFrom(r.Context()).IsValid()
}

func (p tailnetProfile) identify(r *http.Request) (auth.Identity, error) {
	peer := auth.PeerAddrFrom(r.Context())
	if !peer.IsValid() {
		return auth.Identity{}, errNoPeer
	}
	identity, err := p.resolve(r.Context(), peer)
	if refusal, ok := errors.AsType[*auth.UnidentifiedError](err); ok {
		p.logger.Warn("refusing the authorizing peer", "peer", peer, "err", logError(err))
		return auth.Identity{}, refusal
	}
	if err != nil {
		p.logger.Warn("could not identify the authorizing person", "peer", peer, "err", logError(err))
		return auth.Identity{}, errors.New("the person authorizing could not be identified on the tailnet")
	}
	return identity, nil
}

func (p tailnetProfile) viewer(r *http.Request) (auth.Identity, error) {
	return p.identify(r)
}

// enrollee is the tailnet peer, whom the code must name.
func (p tailnetProfile) enrollee(r *http.Request, _ string) (auth.Identity, error) {
	identity, err := p.identify(r)
	if errors.Is(err, errNoPeer) {
		return auth.Identity{}, refusalError("Open this page from a device on the tailnet.")
	}
	return identity, err
}

func (tailnetProfile) enrollable(string) error { return nil }
func (tailnetProfile) people() []auth.Identity { return nil }

func (p tailnetProfile) present(ctx context.Context, subject string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, memberTimeout)
	defer cancel()
	return p.member(ctx, subject)
}

// passkeyProfile identifies the person by the session their passkey sign-in
// started. Only the configured people can sign in.
type passkeyProfile struct {
	configured  []auth.Identity
	sessions    *table[session]
	enrollments *table[enrollment]
}

func (passkeyProfile) admits(*http.Request) bool { return true }

func (p passkeyProfile) identify(r *http.Request) (auth.Identity, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return auth.Identity{}, errSignIn
	}
	current, ok := p.sessions.peek(cookie.Value)
	if !ok {
		return auth.Identity{}, errSignIn
	}
	for _, person := range p.configured {
		if person.Subject == current.subject {
			person.Origin.PasskeyOnly = true
			if addr := auth.ClientAddrFrom(r.Context()); addr.IsValid() {
				person.Origin.Addr = addr.Unmap().String()
			}
			return person, nil
		}
	}
	return auth.Identity{}, errSignIn
}

// viewer is nobody, since only the code in the page's fragment says who the
// enrollment is for.
func (passkeyProfile) viewer(*http.Request) (auth.Identity, error) {
	return auth.Identity{}, nil
}

// enrollee is whoever the code names, since the code is the only proof there
// is.
func (p passkeyProfile) enrollee(_ *http.Request, code string) (auth.Identity, error) {
	e, ok := p.enrollments.peek(code)
	if !ok {
		return auth.Identity{}, errEnrollmentSpent
	}
	person, ok := p.byEmail(e.email)
	if !ok {
		return auth.Identity{}, errEnrollmentSpent
	}
	return person, nil
}

func (p passkeyProfile) enrollable(email string) error {
	if _, ok := p.byEmail(email); !ok {
		return fmt.Errorf("authserver: %s is not in consent.people", email)
	}
	return nil
}

func (p passkeyProfile) people() []auth.Identity { return p.configured }

// present always holds: a fixed grant lifetime bounds this profile's grants.
func (passkeyProfile) present(context.Context, string) (bool, error) { return true, nil }

func (p passkeyProfile) byEmail(email string) (auth.Identity, bool) {
	for _, person := range p.configured {
		if strings.EqualFold(person.Email, email) {
			return person, true
		}
	}
	return auth.Identity{}, false
}

// refuse answers a request the profile could not identify anyone on.
func (s *Server) refuse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNoPeer):
		s.renderNotOnTailnet(w)
	case errors.Is(err, errSignIn):
		s.renderSignIn(w)
	default:
		s.renderFailure(w, http.StatusForbidden, "Not identified", "tailgate could not tell who is asking.", err)
	}
}
