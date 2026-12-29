// Package auth issues and verifies tailgate's bearer tokens and authorizes
// identities against policy.
//
// tailgate is its own issuer. Tokens are opaque random strings looked up by
// digest, so nothing is signed, nothing is parsed, and no JOSE or JWT
// dependency belongs here. The tables persist as digests when a state file is
// configured, and otherwise a restart forgets every token and clients recover
// through the ordinary 401 challenge.
package auth

// Identity is the person a token was issued to. Subject is the bare decimal
// tailnet user ID and Email the tailnet login name. Claims carries both plus
// the person's display name and the grant's client and audience, which a
// policy's claim conditions match.
type Identity struct {
	Subject string
	Email   string
	Claims  map[string]any
}

// UnidentifiedError is an identity source's refusal to put a person behind a
// connection it did resolve, such as one from a relay or a tagged node. Its
// reason is safe to show the person, unlike a failed lookup's error.
type UnidentifiedError struct {
	Reason string
}

func (u *UnidentifiedError) Error() string { return u.Reason }

// Decision is the outcome of an authorization check. It is recorded verbatim in
// the audit log.
type Decision struct {
	Identity Identity
	Upstream string
	Allow    bool
	Reason   string
	// Rule names the allow condition that matched, as "policy[i].allow[j]"
	// against the configured policy. It is empty on a denial, where Reason
	// carries why no rule applied.
	Rule string
}
