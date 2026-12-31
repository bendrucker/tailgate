package authserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/cimd"
)

// pendingAuthorization is a validated authorization request waiting on the
// person's decision. It is bound to the subject identified when the consent
// page was rendered, so the decision must come from the same person.
type pendingAuthorization struct {
	clientID    string
	redirectURI string
	state       string
	challenge   string
	upstream    string
	resource    string
	subject     string
	// passkey is the ceremony the page started, which the approval answers.
	passkey ceremony
	// replaceable are the person's live grants for this client and upstream
	// that the page offered to replace.
	replaceable []string
}

// authorizationCode is an approved grant waiting to be redeemed.
type authorizationCode struct {
	grant       auth.Grant
	redirectURI string
	challenge   string
	// replaces is the grant the person chose to replace, revoked once the
	// code is redeemed, or empty to keep every earlier grant.
	replaces string
}

func (s *Server) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.serveConsent(w, r)
	case http.MethodPost:
		s.serveDecision(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveConsent validates an authorization request and renders the consent
// page. Fetching the client's metadata document is an egress path, so it
// waits on everything that can refuse the request without it: the browser
// must be navigating to the page, a person must be behind the connection,
// and policy must not already deny them the upstream the request names.
// Failures before the redirect URI is validated are answered as pages, since
// there is nowhere trustworthy to send the browser. Failures after it are
// the client's to hear, per RFC 6749 section 4.1.2.1, but nobody has agreed
// to anything yet, and redirecting on a request built to fail would make
// tailgate an open redirector to any URI a client document registers, per
// RFC 9700 section 4.11. Those are pages too, with a link that carries the
// error to the client if the person follows it.
func (s *Server) serveConsent(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyProfile() && !auth.PeerAddrFrom(r.Context()).IsValid() {
		s.renderNotOnTailnet(w)
		return
	}
	if !navigation(r.Header) {
		s.renderError(w, http.StatusBadRequest, "Open this page directly", "The browser asked for this page as part of another page rather than navigating to it, so tailgate will not start an authorization. Open the link from the client directly.")
		return
	}

	query := r.URL.Query()
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method", "resource"} {
		if len(query[key]) > 1 {
			s.renderError(w, http.StatusBadRequest, "Invalid authorization request", "The request repeats the "+key+" parameter.")
			return
		}
	}

	clientID := query.Get("client_id")
	clientURL, err := cimd.ParseClientID(clientID)
	if err != nil {
		s.logger.Warn("refusing authorization request", "client_id", logValue(clientID), "err", logError(err))
		s.renderError(w, http.StatusBadRequest, "Unknown client", "The client_id is not a client metadata document URL, so tailgate cannot tell which application is asking.")
		return
	}
	identity, err := s.requester(r)
	if errors.Is(err, errSignIn) {
		s.renderSignIn(w)
		return
	}
	if err != nil {
		s.renderFailure(w, http.StatusForbidden, "Not identified", "tailgate could not tell who is asking.", err)
		return
	}
	if !s.firstUse && len(s.tokens.Passkeys(identity.Subject)) == 0 {
		s.logger.Warn("refusing consent for a person with no passkey", "sub", identity.Subject, "email", identity.Email)
		s.renderError(w, http.StatusForbidden, "No passkey on record", "Approving a client takes your tailgate passkey, and none is enrolled for "+identity.Email+". Whoever runs tailgate can create an enrollment link by running tailgate enroll "+identity.Email+" on its host.")
		return
	}
	resourceURL := query.Get("resource")
	upstream, known := s.upstreamFor(resourceURL)
	if known {
		if decision := s.allows(identity, clientID, resourceURL, upstream); !decision.Allow {
			s.logger.Warn("refusing consent no policy would honor", "client_id", logValue(clientID), "upstream", logValue(upstream), "sub", identity.Subject, "reason", decision.Reason)
			s.renderError(w, http.StatusForbidden, "No access to "+upstream, "No policy rule lets you reach "+upstream+" through this client, so tailgate will not issue a token for it. A rule for "+upstream+" in tailgate's config grants access.")
			return
		}
	}
	client, err := s.clients.Fetch(r.Context(), clientID)
	if err != nil {
		s.logger.Warn("refusing authorization request", "client_id", logValue(clientID), "err", logError(err))
		s.renderError(w, http.StatusBadRequest, "Unknown client", "tailgate could not load a valid client metadata document from the client_id URL, so it cannot tell which application is asking.")
		return
	}

	redirectURI, ok := resolveRedirectURI(query.Get("redirect_uri"), client.RedirectURIs)
	if !ok {
		s.logger.Warn("refusing authorization request", "client_id", logValue(clientID), "err", "redirect_uri is not registered in the client metadata document")
		s.renderError(w, http.StatusBadRequest, "Redirect not registered", "The redirect_uri is not one the client's metadata document registers, so tailgate will not send an authorization code there.")
		return
	}
	redirectURL, err := url.Parse(redirectURI)
	if err != nil {
		s.renderFailure(w, http.StatusBadRequest, "Redirect not registered", "The redirect address could not be read, so tailgate will not send an authorization code to it.", err)
		return
	}

	state := query.Get("state")
	if query.Get("response_type") != "code" {
		s.renderClientError(w, http.StatusBadRequest, redirectURI, state, "unsupported_response_type", "only the code response type is supported",
			"The client asked for a kind of authorization tailgate does not offer. This is a fault in the client, and nothing was authorized.")
		return
	}
	challenge := query.Get("code_challenge")
	if query.Get("code_challenge_method") != "S256" || !validCodeChallenge(challenge) {
		s.renderClientError(w, http.StatusBadRequest, redirectURI, state, "invalid_request", "PKCE with the S256 code_challenge_method is required",
			"The client did not send the proof of possession tailgate requires. This is a fault in the client, and nothing was authorized.")
		return
	}
	if !known {
		s.renderClientError(w, http.StatusBadRequest, redirectURI, state, "invalid_target", "resource must be the canonical URL of a configured upstream",
			"The client asked for access to something that is not one of tailgate's upstreams. Nothing was authorized.")
		return
	}

	passkey, options := s.passkeys.approval(identity)
	ceremony, err := json.Marshal(map[string]any{"enroll": passkey.creates(), "publicKey": options})
	if err != nil {
		s.logger.Error("starting the passkey ceremony", "sub", identity.Subject, "err", err)
		s.renderClientError(w, http.StatusInternalServerError, redirectURI, state, "server_error", "tailgate could not start the passkey check",
			"tailgate could not start the passkey check. Nothing was authorized.")
		return
	}

	existing := s.existingGrants(identity.Subject, clientID, resourceURL)
	handle, ok := s.pending.putWithin(pendingAuthorization{
		clientID:    clientID,
		redirectURI: redirectURI,
		state:       state,
		challenge:   challenge,
		upstream:    upstream,
		resource:    resourceURL,
		subject:     identity.Subject,
		passkey:     passkey,
		replaceable: grantIDs(existing),
	}, maxPendingPerSubject, func(other pendingAuthorization) bool { return other.subject == identity.Subject })
	if !ok {
		s.renderClientError(w, http.StatusServiceUnavailable, redirectURI, state, "temporarily_unavailable", "too many authorization requests are waiting on a decision",
			"Too many authorization requests are waiting on a decision. Start the connection again from the client in a few minutes.")
		return
	}

	s.logger.Info("consent page shown", "client_id", logValue(clientID), "upstream", logValue(upstream), "sub", identity.Subject, "enroll", passkey.creates())
	s.renderConsent(w, consentPage{
		Request:      handle,
		ClientName:   client.ClientName,
		ClientHost:   clientURL.Host,
		ClientURI:    client.ClientURI,
		RedirectHost: redirectURL.Host,
		Upstream:     upstream,
		Resource:     resourceURL,
		Person:       identity.Email,
		PersonName:   displayName(identity),
		Ceremony:     string(ceremony),
		Enroll:       passkey.creates(),
		Existing:     existingRows(existing),
	})
}

// navigation reports whether the browser says it is navigating to the page,
// by the fetch metadata it sends. The consent page is a GET authenticated by
// where it comes from, so an image, script, or fetch on any page the person
// has open would otherwise render one in their name, fetching a client
// document and taking one of their pending requests each time. A request
// without the headers passes, since every current browser sends them and a
// tool that is no browser has no page behind it.
func navigation(h http.Header) bool {
	for name, want := range map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"} {
		for _, value := range h.Values(name) {
			if value != want {
				return false
			}
		}
	}
	return true
}

// serveDecision consumes the pending request the consent form names and
// either mints a code or reports the refusal. The person is identified again,
// since the form arrived on a connection of its own.
func (s *Server) serveDecision(w http.ResponseWriter, r *http.Request) {
	peer := auth.PeerAddrFrom(r.Context())
	if !s.passkeyProfile() && !peer.IsValid() {
		s.renderNotOnTailnet(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, http.StatusBadRequest, "Invalid form", "tailgate could not read the consent form.")
		return
	}

	pending, ok := s.pending.take(r.PostForm.Get("request"))
	if !ok {
		s.renderError(w, http.StatusBadRequest, "Authorization request expired", "This consent page is no longer valid. Start the connection again from the client.")
		return
	}

	identity, err := s.requester(r)
	if err != nil {
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", err.Error())
		return
	}
	if identity.Subject != pending.subject {
		s.logger.Warn("refusing consent from a different person", "client_id", logValue(pending.clientID), "sub", identity.Subject, "expected", pending.subject)
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", "the consent page was answered by a different person than it was shown to")
		return
	}
	if r.PostForm.Get("decision") != "approve" {
		s.logger.Info("authorization declined", "client_id", logValue(pending.clientID), "upstream", logValue(pending.upstream), "sub", identity.Subject)
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", "the person declined the request")
		return
	}
	if decision := s.allows(identity, pending.clientID, pending.resource, pending.upstream); !decision.Allow {
		s.logger.Warn("refusing an approval no policy would honor", "client_id", logValue(pending.clientID), "upstream", logValue(pending.upstream), "sub", identity.Subject, "reason", decision.Reason)
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", "no policy rule lets the person reach this resource")
		return
	}
	replaces, ok := pending.replacement(r.PostForm.Get("replace"))
	if !ok {
		s.logger.Warn("refusing an approval that names a grant the page did not offer", "client_id", logValue(pending.clientID), "sub", identity.Subject)
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", "the consent form named a grant to replace that it did not offer")
		return
	}

	if _, err := s.passkeys.finish(pending.passkey, r.PostForm.Get("credential")); err != nil {
		s.logger.Warn("refusing an approval the person's passkey did not sign", "client_id", logValue(pending.clientID), "sub", identity.Subject, "enroll", pending.passkey.creates(), "err", logError(err))
		redirectError(w, r, pending.redirectURI, pending.state, "access_denied", "the approval was not confirmed with the person's passkey")
		return
	}
	if pending.passkey.kind == ceremonyFirstUse {
		// A warning every time, since nothing here can tell a person's first
		// enrollment from one that follows a lost record, and the second is
		// when someone else may have got there before them.
		s.logger.Warn("passkey enrolled for a person with none on record", "sub", identity.Subject, "email", identity.Email, "peer", peer, "client_id", logValue(pending.clientID))
	}

	code, ok := s.codes.put(authorizationCode{
		grant: auth.Grant{
			Identity: identity,
			ClientID: pending.clientID,
			Resource: pending.resource,
		},
		redirectURI: pending.redirectURI,
		challenge:   pending.challenge,
		replaces:    replaces,
	})
	if !ok {
		redirectError(w, r, pending.redirectURI, pending.state, "temporarily_unavailable", "too many authorization codes are waiting to be redeemed")
		return
	}

	s.logger.Info("authorization approved", "client_id", logValue(pending.clientID), "upstream", logValue(pending.upstream), "sub", identity.Subject, "replaces", replaces != "")
	params := url.Values{"code": {code}}
	if pending.state != "" {
		params.Set("state", pending.state)
	}
	redirectWith(w, r, pending.redirectURI, params)
}

// allows evaluates policy against the identity a token for this approval
// would carry. Consent checks it on the page and again on the decision, since
// a reload can change policy in between, so a person no rule lets reach the
// upstream is refused before a token exists rather than on every request
// after.
func (s *Server) allows(identity auth.Identity, clientID, resourceURL, upstream string) auth.Decision {
	return s.authorize(auth.Grant{Identity: identity, ClientID: clientID, Resource: resourceURL}.Caller(), upstream)
}

// existingGrants are the person's live grants for the client and upstream a
// consent page is for. A hosted client sends nothing that tells one of its
// accounts from another, and every account shares the client's ID, so the
// person is the one who knows which of these the new approval replaces.
func (s *Server) existingGrants(subject, clientID, resourceURL string) []auth.GrantInfo {
	return slices.DeleteFunc(s.tokens.Grants(subject), func(g auth.GrantInfo) bool {
		return g.ClientID != clientID || g.Resource != resourceURL
	})
}

func grantIDs(grants []auth.GrantInfo) []string {
	ids := make([]string, 0, len(grants))
	for _, g := range grants {
		ids = append(ids, g.ID)
	}
	return ids
}

// replacement reads the consent form's choice of grant to replace. "new"
// keeps every earlier grant, and so does a form that names none, which is
// what a page with nothing to replace sends. Any other value must be a grant
// the page offered.
func (p pendingAuthorization) replacement(choice string) (string, bool) {
	switch {
	case choice == "" || choice == keepGrants:
		return "", true
	case slices.Contains(p.replaceable, choice):
		return choice, true
	default:
		return "", false
	}
}

// keepGrants is the consent form's value for adding a grant beside the
// person's earlier ones.
const keepGrants = "new"

// errNoPeer is a request under the tailnet profile from no tailnet peer, such
// as one over Funnel.
var errNoPeer = errors.New("open this page from a device on the tailnet")

// passkeyProfile reports whether a passkey sign-in identifies people in place
// of the tailnet.
func (s *Server) passkeyProfile() bool {
	return len(s.people) > 0
}

// requester resolves the person asking: by their session under the passkey
// profile, or by the tailnet peer the connection came from. A request that
// needs to sign in first gets errSignIn, and one from no tailnet peer
// errNoPeer.
func (s *Server) requester(r *http.Request) (auth.Identity, error) {
	if s.passkeyProfile() {
		return s.sessionIdentity(r)
	}
	peer := auth.PeerAddrFrom(r.Context())
	if !peer.IsValid() {
		return auth.Identity{}, errNoPeer
	}
	return s.identifyPeer(r, peer)
}

// identifyPeer resolves the connection's tailnet peer to a person. The error
// is safe to show the client: it names the category of refusal and nothing
// about the tailnet.
func (s *Server) identifyPeer(r *http.Request, peer netip.AddrPort) (auth.Identity, error) {
	identity, err := s.identify(r.Context(), peer)
	if refusal, ok := errors.AsType[*auth.UnidentifiedError](err); ok {
		s.logger.Warn("refusing the authorizing peer", "peer", peer, "err", logError(err))
		return auth.Identity{}, refusal
	}
	if err != nil {
		s.logger.Warn("could not identify the authorizing person", "peer", peer, "err", logError(err))
		return auth.Identity{}, errors.New("the person authorizing could not be identified on the tailnet")
	}
	return identity, nil
}

func displayName(id auth.Identity) string {
	name, _ := id.Claims["name"].(string)
	return name
}
