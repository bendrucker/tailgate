// Package auth issues and verifies tailgate's bearer tokens and authorizes
// identities against policy.
//
// tailgate is its own issuer. Tokens are opaque random strings looked up by
// digest, so nothing is signed, nothing is parsed, and no JOSE or JWT
// dependency belongs here. The tables persist as digests when a state file is
// configured, and otherwise a restart forgets every token and clients recover
// through the ordinary 401 challenge.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Identity is the person a token was issued to. Subject is the bare decimal
// tailnet user ID and Email the tailnet login name. Claims carries both plus
// the person's display name and the grant's client and audience, which a
// policy's claim conditions match.
type Identity struct {
	Subject string
	Email   string
	Claims  map[string]any
	// Origin is where the person was identified from. It is display only, and
	// Grant.Caller leaves it out.
	Origin Origin
}

// Origin is where a person was when they were identified. The zero Origin is
// one that was never recorded.
type Origin struct {
	// Device is the tailnet device the connection came from.
	Device Device `json:"device,omitzero"`
	// PasskeyOnly is whether a passkey alone identified the person, with no
	// tailnet device behind the connection.
	PasskeyOnly bool `json:"passkey_only,omitempty"`
	// Addr is the client's address, recorded with PasskeyOnly when known.
	Addr string `json:"addr,omitempty"`
}

// Device is a tailnet device as it was when a person was identified from it.
type Device struct {
	// ID is the tailnet's stable node ID, which a rename leaves alone.
	ID string `json:"id"`
	// Name is the machine name, which whoever runs the device can influence.
	Name string `json:"name"`
	// Added is when the device joined the tailnet, by the coordination
	// server's clock. It is zero when the server did not say.
	Added time.Time `json:"added,omitzero"`
}

// userIDSize is how many bytes of the digest a user ID keeps.
const userIDSize = 16

// UserID is the pseudonymous ID upstreams file a person's data under: 32
// lowercase hex characters, a truncated SHA-256 of Subject. Upstreams store it,
// so changing the derivation is a breaking change.
//
// It is unkeyed because losing a key would orphan that data.
func (i Identity) UserID() string {
	sum := sha256.Sum256([]byte("tailgate-user-id:" + i.Subject))
	return hex.EncodeToString(sum[:userIDSize])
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
