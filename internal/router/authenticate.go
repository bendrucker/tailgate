package router

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/resource"
)

var (
	errMissingToken           = errors.New("router: no bearer token")
	errMalformedAuthorization = errors.New("router: malformed Authorization header")
)

// authenticateStep proves the caller's identity for the upstream. Every
// outcome is audited, including the ones that never reach policy, so the log
// shows why a caller was turned away before evaluation.
type authenticateStep struct{ rt *Router }

func (s authenticateStep) name() string { return "authenticate" }

func (s authenticateStep) check(ex *exchange) *refusal {
	token, err := bearerToken(ex.r.Header)
	if err != nil {
		reason, opts := ReasonNoToken, resource.ChallengeOptions{}
		if errors.Is(err, errMalformedAuthorization) {
			// RFC 6750 section 3.1: a credential was presented and could not be
			// parsed, which is a malformed request rather than a bad token.
			reason = ReasonMalformedAuthorization
			opts = resource.ChallengeOptions{Error: "invalid_request"}
		}
		return s.challenge(ex.up, opts, reason)
	}

	held, id, release, err := s.rt.verifier.Hold(ex.r.Context(), token, ex.up.resourceURL)
	switch {
	case err == nil:
		ex.identity = id
		// Every later step and the transport read the request's context, so
		// swapping it here is what lets a revocation, or the token's expiry,
		// reach a response that is still streaming.
		ex.r = ex.r.WithContext(held)
		ex.releaseGrant = release
		return nil
	case errors.Is(err, auth.ErrInvalidToken):
		return s.challenge(ex.up, resource.ChallengeOptions{Error: "invalid_token"}, tokenReason(err))
	default:
		// auth.ErrUnavailable and anything unclassified: tailgate cannot prove
		// the token either way, so it never challenges the client to
		// re-authenticate a credential that may be perfectly good.
		s.rt.logger.Error("token verification unavailable", "upstream", ex.up.name, "err", err)
		return deny(http.StatusServiceUnavailable, "verification unavailable",
			denied(auth.Identity{}, ex.up.name, ReasonVerifierUnavailable))
	}
}

// challenge builds the refusal that points the client at the upstream's
// protected-resource metadata, which is how a client with no prior
// configuration discovers where to obtain a token.
func (s authenticateStep) challenge(up *upstream, opts resource.ChallengeOptions, reason string) *refusal {
	return deny(http.StatusUnauthorized, "unauthorized",
		denied(auth.Identity{}, up.name, reason)).
		withHeader("WWW-Authenticate", s.rt.resources.Challenge(up.name, opts))
}

// endedInFlight is the refusal for a request whose grant was revoked, or whose
// token expired, before the transport answered it, and nil for any other
// request. A transport takes a canceled context for a caller that hung up and
// writes nothing, which would reach a caller who is still there as an empty
// 200. A response already under way cannot be refused, and the canceled
// context is what cuts it short.
func endedInFlight(rt *Router, ex *exchange) *refusal {
	if ex.rec.wroteHeader {
		return nil
	}
	cause := context.Cause(ex.r.Context())
	if !errors.Is(cause, auth.ErrGrantRevoked) && !errors.Is(cause, auth.ErrTokenExpired) {
		return nil
	}
	return deny(http.StatusUnauthorized, "unauthorized",
		denied(ex.identity, ex.up.name, tokenReason(cause))).
		withHeader("WWW-Authenticate", rt.resources.Challenge(ex.up.name, resource.ChallengeOptions{Error: "invalid_token"}))
}

// tokenReason names the check a token failed, for the audit log alone.
func tokenReason(err error) string {
	switch {
	case errors.Is(err, auth.ErrMalformedToken):
		return ReasonMalformedToken
	case errors.Is(err, auth.ErrUnknownToken):
		return ReasonUnknownToken
	case errors.Is(err, auth.ErrTokenExpired):
		return ReasonTokenExpired
	case errors.Is(err, auth.ErrGrantRevoked):
		return ReasonGrantRevoked
	case errors.Is(err, auth.ErrWrongResource):
		return ReasonWrongUpstream
	}
	return ReasonInvalidToken
}

// bearerToken extracts the RFC 6750 header credential. Repeated Authorization
// headers are malformed rather than resolved to the first: which one a proxy
// would forward is not decidable here.
func bearerToken(header http.Header) (string, error) {
	values := header.Values("Authorization")
	switch len(values) {
	case 0:
		return "", errMissingToken
	case 1:
	default:
		return "", errMalformedAuthorization
	}
	scheme, credential, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errMalformedAuthorization
	}
	token := strings.TrimSpace(credential)
	if token == "" {
		return "", errMalformedAuthorization
	}
	return token, nil
}
