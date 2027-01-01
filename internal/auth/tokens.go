package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalidToken means the bearer failed verification: absent, unknown,
	// expired, or not issued for the requested resource. Handlers map it to
	// 401 with a WWW-Authenticate challenge.
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrMalformedToken means the bearer could not be a token at all. Verify
	// and Hold join it, ErrUnknownToken, ErrWrongResource, ErrGrantRevoked, or
	// ErrTokenExpired to ErrInvalidToken to say which check failed. A handler
	// may tell the caller only ErrInvalidToken: the rest is for the log.
	ErrMalformedToken = errors.New("auth: malformed token")
	// ErrUnknownToken means tailgate has no record of the token, either because
	// it never issued it or because it has since forgotten it.
	ErrUnknownToken = errors.New("auth: unknown token")
	// ErrWrongResource means the token is live and was issued for a resource
	// other than the one requested.
	ErrWrongResource = errors.New("auth: token issued for another resource")
	// ErrUnavailable means verification could not run at all: the caller's
	// token may be fine, tailgate just cannot prove it. Handlers map it to
	// 503, never to a 401 challenge and never to an allow.
	ErrUnavailable = errors.New("auth: verification unavailable")
	// ErrRefreshTokenLeaked means a refresh token was presented after it had
	// been rotated, or by a client it was not issued to. Either way someone
	// other than its owner holds it, and Refresh has revoked every token
	// descended from its grant. It wraps ErrInvalidToken.
	ErrRefreshTokenLeaked = fmt.Errorf("%w: refresh token leaked", ErrInvalidToken)
	// ErrGrantNotFound means no live grant of the person's has the id given.
	ErrGrantNotFound = errors.New("auth: grant not found")
)

const (
	// DefaultAccessTokenTTL is how long an access token verifies, and the
	// longest a request it admitted runs: a stream open that long ends, and
	// its client refreshes and reconnects. Revoking a grant ends its access
	// tokens, and the requests they have open, at once, so the lifetime
	// bounds a client that stops refreshing.
	DefaultAccessTokenTTL = time.Hour
	// DefaultRefreshTokenTTL is how long a refresh token can be redeemed. Each
	// redemption rotates it, so the lifetime bounds an idle client. The tables
	// below are sized for it, so a configured lifetime is never longer.
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
	// DefaultRefreshFamilyLifetime is how long a grant can keep refreshing
	// after its code was redeemed. Rotation renews the refresh lifetime each
	// time, so without it a stolen lineage would refresh forever.
	DefaultRefreshFamilyLifetime = 30 * 24 * time.Hour
	// defaultAccessTokens and defaultRefreshTokens bound the tables. Both are
	// filled only by grants a person approved, so the bound is a memory
	// ceiling.
	defaultAccessTokens  = 16384
	defaultRefreshTokens = 16384
	// defaultConsumedRefreshTokens bounds the record of rotated refresh
	// tokens. Each lives as long as the token it records would have, so a
	// client refreshing hourly holds about 720, and the bound covers about
	// ninety of those.
	defaultConsumedRefreshTokens = 65536
	// defaultConsumedPerGrant bounds what one grant holds of that record. It
	// clears the 720 of a client refreshing hourly, and leaves a grant
	// rotating in a loop a sixty-fourth of the record to fill.
	defaultConsumedPerGrant = 1024
	// endedTokenMemory is how long after an access token's expiry Verify can
	// still say that it expired, rather than that it is unknown.
	endedTokenMemory = 24 * time.Hour
	// defaultRevokedGrants bounds the record of revoked grants. A grant is
	// revoked by a leak or by the person, both rare.
	defaultRevokedGrants = 4096
	// tokenBytes is the entropy behind every token. 32 bytes is 256 bits,
	// which encodes to 43 base64url characters.
	tokenBytes = 32
	// maxTokenLength is far above the 43 characters tailgate mints and far
	// below what is worth hashing.
	maxTokenLength = 512
)

// Grant is the unit both token kinds carry, so a refresh reissues exactly what
// was approved.
type Grant struct {
	Identity Identity
	// ClientID is the CIMD client identifier the grant was approved for. A
	// refresh token is bound to it.
	ClientID string
	// Resource is the audience, minted by resource.URLs, and the only resource
	// the access token verifies against.
	Resource string
	// Name is the person's label for a new grant, which Issue records when it
	// mints the grant. It is display only, and RenameGrant changes it later.
	Name string
	// family names every token pair descended from one authorization code,
	// through any number of refreshes. Issue mints it for a grant that has
	// none, and a redeemed grant carries it forward, so revoking a family
	// reaches the pairs a refresh rotated in after the code was redeemed.
	family string
	// familyStart is when Issue minted family. No refresh token in the family
	// outlives it by more than the family lifetime, when there is one.
	familyStart time.Time
}

// ID names the grant, which RevokeGrant takes. It is empty until Issue mints
// the grant.
func (g Grant) ID() string { return g.family }

// Refreshed is a rotated refresh token: the grant it carried and the pair
// issued in its place.
type Refreshed struct {
	Issued

	Grant Grant
	// Untracked means the record of consumed refresh tokens had no room for
	// this one, because the record or the grant's share of it was full, so a
	// later presentation of it will not be caught as reuse.
	Untracked bool
}

// Issued is the token pair one issuance or refresh returns.
type Issued struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    time.Duration
	family       string
}

// GrantID names the grant the pair was issued under, which RevokeGrant takes.
// It is not a credential: it revokes, and nothing presents it to get access.
func (i Issued) GrantID() string { return i.family }

// GrantInfo describes one live grant for the person it was issued to.
type GrantInfo struct {
	ID       string
	ClientID string
	Resource string
	// Name is the person's label for the grant, or empty.
	Name string
	// Origin is where the person approved the grant from, or zero when it was
	// not recorded.
	Origin Origin
	// Approved is when the authorization code was redeemed.
	Approved time.Time
	// Refreshed is when the grant's newest pair was issued.
	Refreshed time.Time
	// Expires is when the grant's last live token expires without a refresh.
	Expires time.Time
}

// grantEntry is what a token digest resolves to.
type grantEntry struct {
	grant   Grant
	issued  time.Time
	expires time.Time
}

// mintedToken is what is remembered of an access token past its life, to say
// why it no longer verifies.
type mintedToken struct {
	family  string
	expires time.Time
}

// Tokens issues and verifies tailgate's own opaque bearer tokens. A token is 32
// random bytes, and the tables key on its HMAC-SHA256 digest, so neither a heap
// dump nor the state file yields a usable credential, and nobody without the
// key can compute the digest of a token they chose. With WithStateFile the
// tables survive a restart; without it a restart forgets every token, and
// clients recover through the ordinary 401 challenge. It is safe for
// concurrent use.
type Tokens struct {
	now func() time.Time
	// digestKey keys tokenDigest. It comes from the state file's anchor, or
	// is random for tables that live in memory only.
	digestKey  []byte
	refreshTTL func(resource string) time.Duration
	// familyLifetime is zero when grants have no fixed lifetime.
	familyLifetime time.Duration
	access         *tokenCache[grantEntry]
	refresh        *tokenCache[grantEntry]
	// consumed maps a rotated refresh token's digest to its family, so a
	// second presentation is recognized as reuse rather than as an unknown
	// token.
	consumed *consumedTokens
	// revoked holds each revoked grant until no token of it could still be
	// issued, so an Issue racing the revocation removes its own pair.
	revoked *tokenCache[struct{}]
	// minted remembers each access token's digest for a day past its expiry.
	// It only names the reason for a refusal the access table already made, so
	// it is not persisted and may forget.
	minted *tokenCache[mintedToken]
	// inflight ends the requests a grant has open when the grant is revoked.
	inflight inflight
	// passkeys approve consent. They live here so the state file's
	// integrity covers them along with the grants they approve.
	passkeys passkeys
	names    grantNames
	// store is nil when the tables live in memory only. saving serializes
	// snapshots, so the file never moves back to an older state than one
	// already written.
	store  *stateStore
	saving sync.Mutex
}

// TokensOption configures [NewTokens].
type TokensOption func(*tokensOptions)

type tokensOptions struct {
	now                   func() time.Time
	refreshTTL            func(resource string) time.Duration
	familyLifetime        time.Duration
	accessTokens          int
	refreshTokens         int
	consumedRefreshTokens int
	consumedPerGrant      int
	stateFile             *stateFileOption
}

type stateFileOption struct {
	path    string
	anchor  Anchor
	onError func(error)
}

// WithClock replaces the clock used for issue and expiry.
func WithClock(now func() time.Time) TokensOption {
	return func(o *tokensOptions) { o.now = now }
}

// WithRefreshTokenTTL sets how long a refresh token for a resource can
// be redeemed. ttl is asked at every issue, so its answer can change while the
// store is in use, and must not exceed DefaultRefreshTokenTTL.
func WithRefreshTokenTTL(ttl func(resource string) time.Duration) TokensOption {
	return func(o *tokensOptions) { o.refreshTTL = ttl }
}

// WithRefreshFamilyLifetime caps how long after a code is redeemed the grant
// can still be refreshed. Zero leaves only the refresh token's own lifetime,
// which each refresh renews.
func WithRefreshFamilyLifetime(d time.Duration) TokensOption {
	return func(o *tokensOptions) { o.familyLifetime = d }
}

// WithStateFile keeps the token tables in the file at path, read at
// construction and rewritten after every issue and revocation. anchor holds
// the key that digests tokens and authenticates the file, and the generation
// that refuses an older copy of it. onError hears every read or write failure,
// none of which stops issuing: an unreadable or altered file is moved aside
// and the tables start empty, and an older file, which is what a failed write
// leaves, gives up only its passkeys, so a restart can lose grants but never
// revive a revoked one.
func WithStateFile(path string, anchor Anchor, onError func(error)) TokensOption {
	return func(o *tokensOptions) { o.stateFile = &stateFileOption{path: path, anchor: anchor, onError: onError} }
}

// withTableSizes bounds the two tables. Tests use it to exercise eviction.
func withTableSizes(access, refresh int) TokensOption {
	return func(o *tokensOptions) { o.accessTokens, o.refreshTokens = access, refresh }
}

// withConsumedTableSize bounds the record of rotated refresh tokens. Tests use
// it to fill the table.
func withConsumedTableSize(n int) TokensOption {
	return func(o *tokensOptions) { o.consumedRefreshTokens = n }
}

// withConsumedPerGrant bounds one grant's share of the record of rotated
// refresh tokens. Tests use it to fill a grant's share.
func withConsumedPerGrant(n int) TokensOption {
	return func(o *tokensOptions) { o.consumedPerGrant = n }
}

// NewTokens returns an empty token store.
func NewTokens(opts ...TokensOption) *Tokens {
	o := tokensOptions{
		now:                   time.Now,
		refreshTTL:            func(string) time.Duration { return DefaultRefreshTokenTTL },
		familyLifetime:        DefaultRefreshFamilyLifetime,
		accessTokens:          defaultAccessTokens,
		refreshTokens:         defaultRefreshTokens,
		consumedRefreshTokens: defaultConsumedRefreshTokens,
		consumedPerGrant:      defaultConsumedPerGrant,
	}
	for _, opt := range opts {
		opt(&o)
	}
	if o.now == nil {
		o.now = time.Now
	}
	t := &Tokens{
		now:            o.now,
		digestKey:      randomKey(),
		refreshTTL:     o.refreshTTL,
		familyLifetime: o.familyLifetime,
		access:         newTokenCache[grantEntry](o.accessTokens),
		refresh:        newTokenCache[grantEntry](o.refreshTokens),
		consumed:       newConsumedTokens(o.consumedRefreshTokens, o.consumedPerGrant),
		revoked:        newTokenCache[struct{}](defaultRevokedGrants),
		minted:         newTokenCache[mintedToken](o.accessTokens),
		passkeys:       passkeys{people: map[string][]Passkey{}},
		names:          grantNames{names: map[string]string{}},
	}
	if f := o.stateFile; f != nil {
		t.store = newStateStore(f.path, f.anchor, f.onError)
		t.digestKey = deriveKey(f.anchor.Key(), "tailgate token digest")
	}
	t.restore()
	return t
}

// restore fills the tables from the store. Records go in oldest first, so the
// eviction order after a restart matches the one before it, and a record that
// expired while tailgate was stopped is dropped by the put that would store
// it. A lifetime shortened since the file was written applies to the refresh
// tokens in it.
func (t *Tokens) restore() {
	if t.store == nil {
		return
	}
	t.store.sweep()
	state, err := t.store.load()
	if err != nil {
		t.store.report(err)
		t.store.moveAside()
		return
	}
	now := t.now()
	restoreGrants := func(records []grantRecord, table *tokenCache[grantEntry]) {
		for _, record := range records {
			digest, entry, err := record.entry()
			if err != nil {
				t.store.report(err)
				continue
			}
			if table == t.refresh {
				if idle := entry.issued.Add(t.refreshTTL(entry.grant.Resource)); idle.Before(entry.expires) {
					entry.expires = idle
				}
				entry.expires = t.capExpiry(entry.grant, entry.expires)
			}
			table.put(digest, entry, entry.expires, now)
		}
	}
	restoreGrants(state.Access, t.access)
	restoreGrants(state.Refresh, t.refresh)
	t.access.each(now, func(digest string, e grantEntry, _ time.Time) { t.remember(digest, e, now) })
	for _, record := range state.Consumed {
		digest, err := decodeDigest(record.Digest)
		if err != nil {
			t.store.report(err)
			continue
		}
		t.consumed.restore(digest, record.Grant, record.Expires, now)
	}
	for _, record := range state.Revoked {
		t.revoked.add(record.Grant, struct{}{}, record.Expires, now)
	}
	for _, record := range state.Names {
		t.names.set(record.Grant, record.Name)
	}
	for _, record := range state.Passkeys {
		if len(t.passkeys.people) >= maxPasskeyPeople {
			break
		}
		t.passkeys.people[record.Subject] = append(t.passkeys.people[record.Subject], Passkey{ID: record.ID, PublicKey: record.PublicKey, SignCount: record.SignCount, BackupEligible: record.BackupEligible})
	}
}

// persist writes the tables as they stand. The snapshot is taken under
// saving, so of two racing writes the later one carries both changes. A
// failed write is reported, puts the file's token tables out of use, and is
// returned.
func (t *Tokens) persist() error {
	if t.store == nil {
		return nil
	}
	t.saving.Lock()
	defer t.saving.Unlock()
	now := t.now()
	var state stateFile
	live := map[string]bool{}
	t.access.each(now, func(digest string, e grantEntry, _ time.Time) {
		state.Access = append(state.Access, grantRecordOf(digest, e))
		live[e.grant.family] = true
	})
	t.refresh.each(now, func(digest string, e grantEntry, _ time.Time) {
		state.Refresh = append(state.Refresh, grantRecordOf(digest, e))
		live[e.grant.family] = true
	})
	for family, name := range t.names.keep(live) {
		state.Names = append(state.Names, nameRecord{Grant: family, Name: name})
	}
	slices.SortFunc(state.Names, func(a, b nameRecord) int { return strings.Compare(a.Grant, b.Grant) })
	t.consumed.each(now, func(digest, grant string, expires time.Time) {
		state.Consumed = append(state.Consumed, consumedRecord{Digest: encodeDigest(digest), Grant: grant, Expires: expires})
	})
	t.revoked.each(now, func(grant string, _ struct{}, expires time.Time) {
		state.Revoked = append(state.Revoked, revokedRecord{Grant: grant, Expires: expires})
	})
	t.passkeys.mu.Lock()
	for subject, enrolled := range t.passkeys.people {
		for _, p := range enrolled {
			state.Passkeys = append(state.Passkeys, passkeyRecord{Subject: subject, ID: p.ID, PublicKey: p.PublicKey, SignCount: p.SignCount, BackupEligible: p.BackupEligible})
		}
	}
	t.passkeys.mu.Unlock()
	err := t.store.save(state)
	if err != nil {
		err = errors.Join(err, t.store.discard())
		t.store.report(err)
	}
	return err
}

// Issue mints an access and refresh token pair for g. The grant is copied, so
// the caller's slices and claim map stay its own. The refresh token expires
// after the refresh TTL or at the end of the family's lifetime, whichever
// comes first.
//
// A failed write of the new pair is reported and not returned: the pair works
// until a restart, which sends the client back through consent.
//
// A grant revoked while its refresh token was being redeemed is refused with
// ErrInvalidToken. The pair is stored before the revocation record is checked,
// and a revocation records the grant before deleting its tokens, so whichever
// runs second sees the other's work and no pair outlives its grant.
func (t *Tokens) Issue(g Grant) (Issued, error) {
	now := t.now()
	if g.family == "" {
		g.family = newToken()
		g.familyStart = now
		t.names.set(g.family, g.Name)
	}
	g.Name = ""
	entry := grantEntry{grant: cloneGrant(g), issued: now, expires: now.Add(DefaultAccessTokenTTL)}
	access := newToken()
	digest := t.tokenDigest(access)
	t.access.put(digest, entry, entry.expires, now)
	t.remember(digest, entry, now)

	entry.expires = t.capExpiry(g, now.Add(t.refreshTTL(g.Resource)))
	refresh := newToken()
	t.refresh.put(t.tokenDigest(refresh), entry, entry.expires, now)

	if _, revoked := t.revoked.get(g.family, now); revoked {
		t.deleteFamily(g.family)
		return Issued{}, fmt.Errorf("%w: %w", ErrInvalidToken, ErrGrantRevoked)
	}
	_ = t.persist()
	return Issued{AccessToken: access, RefreshToken: refresh, ExpiresIn: DefaultAccessTokenTTL, family: g.family}, nil
}

// capExpiry is expires, or the end of g's lifetime when that comes first.
func (t *Tokens) capExpiry(g Grant, expires time.Time) time.Time {
	if t.familyLifetime <= 0 {
		return expires
	}
	if end := g.familyStart.Add(t.familyLifetime); end.Before(expires) {
		return end
	}
	return expires
}

// PeekRefresh returns the grant of a live refresh token issued to clientID,
// leaving the token in place. It admits nothing: Refresh makes every check
// again, and answers a token this does not find.
func (t *Tokens) PeekRefresh(refreshToken, clientID string) (Grant, bool) {
	if validateTokenSyntax(refreshToken) != nil {
		return Grant{}, false
	}
	entry, ok := t.refresh.get(t.tokenDigest(refreshToken), t.now())
	if !ok || entry.grant.ClientID != clientID {
		return Grant{}, false
	}
	return cloneGrant(entry.grant), true
}

// Refresh rotates a refresh token, consuming it and issuing a fresh pair under
// its grant. The token is single use, and a consumed one is remembered until
// it would have expired. Presenting it again means two parties hold it, and the Security BCP (RFC 9700 section 4.14.2) answers by
// revoking the whole family, since tailgate cannot tell which of them is the
// owner. A token presented by a client other than the one it was issued to is
// consumed and its family revoked the same way, since RFC 6749 section 10.4
// treats that as a leaked token. Both refusals wrap ErrRefreshTokenLeaked.
//
// The consumed token is written with the new pair, not before it. Were it
// written alone, a crash in between would leave the client holding only the
// old token and find it reused after the restart. A grant revoked between the
// two is refused with an error wrapping ErrGrantRevoked.
//
// accept, when not nil, sees the grant before the token is consumed. An error
// from it is returned as is and leaves the token in place, so a request the
// caller refuses for its own parameters can be corrected and retried. Every
// other refusal wraps ErrInvalidToken.
func (t *Tokens) Refresh(refreshToken, clientID string, accept func(Grant) error) (Refreshed, error) {
	redeemed, err := t.redeem(refreshToken, clientID, accept)
	if err != nil {
		return Refreshed{}, err
	}
	redeemed.Issued, err = t.Issue(redeemed.Grant)
	if err != nil {
		return Refreshed{}, err
	}
	return redeemed, nil
}

// redeem is the half of Refresh that consumes the token.
func (t *Tokens) redeem(refreshToken, clientID string, accept func(Grant) error) (Refreshed, error) {
	if err := validateTokenSyntax(refreshToken); err != nil {
		return Refreshed{}, err
	}
	key := t.tokenDigest(refreshToken)
	now := t.now()
	var refused error
	tracked := true
	// The consumed record is written under the refresh table's lock, so a
	// concurrent presentation of the same token finds one or the other.
	entry, ok := t.refresh.take(key, now, func(e grantEntry) bool {
		if e.grant.ClientID == clientID && accept != nil {
			if refused = accept(cloneGrant(e.grant)); refused != nil {
				return false
			}
		}
		tracked = t.consumed.add(key, e.grant.family, e.expires, now)
		return true
	})
	switch {
	case refused != nil:
		return Refreshed{}, refused
	case ok && entry.grant.ClientID != clientID:
		_ = t.revokeFamily(entry.grant.family)
		return Refreshed{}, fmt.Errorf("%w: presented by a client it was not issued to", ErrRefreshTokenLeaked)
	case ok:
		return Refreshed{Grant: entry.grant, Untracked: !tracked}, nil
	}
	if family, reused := t.consumed.family(key, now); reused {
		_ = t.revokeFamily(family)
		return Refreshed{}, fmt.Errorf("%w: presented again after it was rotated", ErrRefreshTokenLeaked)
	}
	return Refreshed{}, fmt.Errorf("%w: unknown, expired, or already used", ErrInvalidToken)
}

// RevokeGrant forgets every token issued under the grant id names, including
// the pairs later refreshes rotated in. The authorization server calls it
// when a code is replayed, which RFC 6749 section 4.1.2 answers by revoking
// what the first redemption issued, and when the person revokes a grant. An
// empty id revokes nothing.
//
// The revocation takes effect in memory whatever happens on disk. The error
// is a failed write of it, after which the file's token tables are out of use
// so a restart cannot revive the grant, unless the error says that failed too.
func (t *Tokens) RevokeGrant(id string) error {
	return t.revokeFamily(id)
}

// revokeFamily records the revocation before deleting, which is the order
// Issue relies on to never leave a pair behind.
func (t *Tokens) revokeFamily(family string) error {
	if family == "" {
		return nil
	}
	now := t.now()
	// With its tokens deleted, only an Issue already racing this call can
	// mint another, and no token that one leaves outlives the longest TTL.
	// When the record is full of live revocations, add refuses and the tokens
	// still go.
	t.revoked.add(family, struct{}{}, now.Add(DefaultRefreshTokenTTL), now)
	t.deleteFamily(family)
	return t.persist()
}

// deleteFamily forgets the family's tokens and then ends the requests they
// admitted, which is the order Hold relies on to never leave a request running
// under a revoked grant.
func (t *Tokens) deleteFamily(family string) {
	sameFamily := func(e grantEntry) bool { return e.grant.family == family }
	t.access.deleteWhere(sameFamily)
	t.refresh.deleteWhere(sameFamily)
	t.inflight.revoke(family)
	t.names.set(family, "")
}

// RenameGrant sets the name of subject's grant id, or clears it when name is
// empty. It returns ErrGrantNotFound when id is not a live grant of
// subject's, and ErrInvalidGrantName for a name ParseGrantName refuses. The
// error otherwise is a failed write, and the name holds in memory.
func (t *Tokens) RenameGrant(subject, id, name string) error {
	name, err := ParseGrantName(name)
	if err != nil {
		return err
	}
	if _, ok := t.owned(subject, id); !ok {
		return ErrGrantNotFound
	}
	t.names.set(id, name)
	return t.persist()
}

// RevokeOwned revokes the grant id names if it is one of subject's live
// grants, and returns it. Any other id is ErrGrantNotFound, so a person can
// revoke only their own grants. An error from saving the revocation comes back
// with the grant, as from RevokeGrant.
func (t *Tokens) RevokeOwned(subject, id string) (GrantInfo, error) {
	grant, ok := t.owned(subject, id)
	if !ok {
		return GrantInfo{}, ErrGrantNotFound
	}
	return grant, t.revokeFamily(id)
}

// owned finds id among subject's live grants.
func (t *Tokens) owned(subject, id string) (GrantInfo, bool) {
	grants := t.Grants(subject)
	i := slices.IndexFunc(grants, func(g GrantInfo) bool { return g.ID == id })
	if id == "" || i < 0 {
		return GrantInfo{}, false
	}
	return grants[i], true
}

// Grants lists the live grants issued to subject, newest approval first.
func (t *Tokens) Grants(subject string) []GrantInfo {
	now := t.now()
	byID := map[string]*GrantInfo{}
	visit := func(_ string, e grantEntry, expires time.Time) {
		if e.grant.Identity.Subject != subject || e.grant.family == "" {
			return
		}
		info, ok := byID[e.grant.family]
		if !ok {
			info = &GrantInfo{
				ID:       e.grant.family,
				ClientID: e.grant.ClientID,
				Resource: e.grant.Resource,
				Name:     t.names.get(e.grant.family),
				Origin:   e.grant.Identity.Origin,
				Approved: e.grant.familyStart,
			}
			byID[e.grant.family] = info
		}
		if e.issued.After(info.Refreshed) {
			info.Refreshed = e.issued
		}
		if expires.After(info.Expires) {
			info.Expires = expires
		}
	}
	t.access.each(now, visit)
	t.refresh.each(now, visit)
	grants := make([]GrantInfo, 0, len(byID))
	for _, info := range byID {
		grants = append(grants, *info)
	}
	slices.SortFunc(grants, func(a, b GrantInfo) int { return b.Approved.Compare(a.Approved) })
	return grants
}

// Verify returns the caller's identity if token is a live access token issued
// for resourceURL. The resource string must come from resource.URLs so the
// audience comparison is byte-exact against what the client requested and
// the person approved.
//
// Any verification failure returns ErrInvalidToken, joined to the check that
// failed. A call with no resource to check against returns ErrUnavailable,
// since that is a wiring fault rather than a bad credential.
func (t *Tokens) Verify(_ context.Context, token, resourceURL string) (Identity, error) {
	entry, err := t.liveAccess(token, resourceURL)
	if err != nil {
		return Identity{}, err
	}
	return entry.identity(), nil
}

// Hold is Verify for a request that is about to be served. The context it
// returns derives from ctx and is canceled the moment the token's grant is
// revoked, with ErrGrantRevoked as its cause, or the token expires, with
// ErrTokenExpired, so a response still streaming then stops. release must be
// called when the request ends, however it ends. The errors are Verify's, and
// with one there is nothing to release.
//
// The request is registered before the token is checked a second time, and a
// revocation deletes the grant's tokens before it cancels what is registered.
// Whichever runs second sees the other's work: a request racing its grant's
// revocation is either refused here or canceled, never left running.
//
// Ending at expiry makes the access token's lifetime bound what a stolen one
// can keep open. A client holding the refresh token redeems it and sends the
// request again, with nobody present.
func (t *Tokens) Hold(ctx context.Context, token, resourceURL string) (context.Context, Identity, func(), error) {
	entry, err := t.liveAccess(token, resourceURL)
	if err != nil {
		return nil, Identity{}, nil, err
	}
	held, release := t.inflight.hold(ctx, entry.grant.family, entry.expires.Sub(t.now()))
	if _, err := t.liveAccess(token, resourceURL); err != nil {
		release()
		return nil, Identity{}, nil, err
	}
	return held, entry.identity(), release, nil
}

// liveAccess resolves token to its grant if it is a live access token issued
// for resourceURL.
func (t *Tokens) liveAccess(token, resourceURL string) (grantEntry, error) {
	if err := validateTokenSyntax(token); err != nil {
		return grantEntry{}, err
	}
	if resourceURL == "" {
		return grantEntry{}, fmt.Errorf("%w: no audience to check the token against", ErrUnavailable)
	}
	digest, now := t.tokenDigest(token), t.now()
	entry, ok := t.access.get(digest, now)
	if !ok {
		return grantEntry{}, fmt.Errorf("%w: %w", ErrInvalidToken, t.whyEnded(digest, now))
	}
	if entry.grant.Resource != resourceURL {
		return grantEntry{}, fmt.Errorf("%w: %w", ErrInvalidToken, ErrWrongResource)
	}
	return entry, nil
}

func (t *Tokens) remember(digest string, e grantEntry, now time.Time) {
	t.minted.put(digest, mintedToken{family: e.grant.family, expires: e.expires}, e.expires.Add(endedTokenMemory), now)
}

// whyEnded says why no live access token has digest. It is asked only once the
// access table has refused the token, so its answer never admits one. A token
// tailgate issued and has since forgotten is ErrUnknownToken.
func (t *Tokens) whyEnded(digest string, now time.Time) error {
	token, ok := t.minted.get(digest, now)
	if !ok {
		return ErrUnknownToken
	}
	if _, revoked := t.revoked.get(token.family, now); revoked {
		return ErrGrantRevoked
	}
	if !now.Before(token.expires) {
		return ErrTokenExpired
	}
	return ErrUnknownToken
}

// Caller is the identity a token issued under g presents to policy, which
// lets consent check policy before any token exists. Its claims are sub,
// email, and config.MatchClaims, rebuilt per call so no request
// shares a map with another. Anything else a stored grant carries, such as
// a node name recorded before tailgate stopped keeping one, is left out.
func (g Grant) Caller() Identity {
	claims := map[string]any{
		"sub":       g.Identity.Subject,
		"client_id": g.ClientID,
		"aud":       g.Resource,
	}
	if g.Identity.Email != "" {
		claims["email"] = g.Identity.Email
	}
	if name, ok := g.Identity.Claims["name"].(string); ok && name != "" {
		claims["name"] = name
	}
	return Identity{Subject: g.Identity.Subject, Email: g.Identity.Email, Claims: claims}
}

// identity is the caller's identity with the token's issue and expiry times.
func (e grantEntry) identity() Identity {
	id := e.grant.Caller()
	id.Claims["iat"] = e.issued.Unix()
	id.Claims["exp"] = e.expires.Unix()
	return id
}

func cloneGrant(g Grant) Grant {
	g.Identity.Claims = cloneClaims(g.Identity.Claims)
	return g
}

// cloneClaims deep-copies a claim set. The tables hold the original for the
// token's remaining life and hand a copy to every caller, so nested
// containers are never shared across requests.
func cloneClaims(claims map[string]any) map[string]any {
	cloned := make(map[string]any, len(claims))
	for name, value := range claims {
		cloned[name] = cloneClaimValue(value)
	}
	return cloned
}

func cloneClaimValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneClaims(v)
	case []any:
		cloned := make([]any, len(v))
		for i, element := range v {
			cloned[i] = cloneClaimValue(element)
		}
		return cloned
	default:
		return v
	}
}

// newToken returns a fresh random token. crypto/rand.Read cannot fail on the
// platforms Go supports, so there is no error to propagate.
func newToken() string {
	raw := make([]byte, tokenBytes)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// tokenDigest keys the tables by a keyed hash, so a heap dump or a map
// iteration cannot yield usable credentials, and a record for a token of
// someone's choosing cannot be written without the key.
func (t *Tokens) tokenDigest(token string) string {
	mac := hmac.New(sha256.New, t.digestKey)
	mac.Write([]byte(token))
	return string(mac.Sum(nil))
}

// randomKey is the digest key of tables that live in memory only, which no
// other process ever needs to agree with.
func randomKey() []byte {
	key := make([]byte, AnchorKeySize)
	rand.Read(key)
	return key
}

// validateTokenSyntax rejects bearers that cannot be tailgate tokens before
// they are hashed. The grammar is RFC 6750 b64token, which excludes the CR,
// LF, and non-ASCII bytes a caller might use to smuggle content into
// tailgate's logs. Errors quote the offending offset and never the token.
func validateTokenSyntax(token string) error {
	if token == "" {
		return fmt.Errorf("%w: %w: empty", ErrInvalidToken, ErrMalformedToken)
	}
	if len(token) > maxTokenLength {
		return fmt.Errorf("%w: %w: %d bytes exceeds the %d byte limit", ErrInvalidToken, ErrMalformedToken, len(token), maxTokenLength)
	}
	for i := range len(token) {
		if !isTokenByte(token[i]) {
			return fmt.Errorf("%w: %w: illegal byte at offset %d", ErrInvalidToken, ErrMalformedToken, i)
		}
	}
	return nil
}

func isTokenByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~+/=", c) >= 0
}

// Holder is a person the tables hold passkeys or live grants for.
type Holder struct {
	Subject string
	// Email and Name come from the person's newest grant, and are empty when
	// they hold only passkeys.
	Email    string
	Name     string
	Passkeys int
	Grants   int
}

// Holders lists everyone holding a passkey or a live grant, ordered by
// subject.
func (t *Tokens) Holders() []Holder {
	bySubject := map[string]*Holder{}
	holder := func(subject string) *Holder {
		h, ok := bySubject[subject]
		if !ok {
			h = &Holder{Subject: subject}
			bySubject[subject] = h
		}
		return h
	}

	t.passkeys.mu.Lock()
	for subject, keys := range t.passkeys.people {
		if len(keys) > 0 {
			holder(subject).Passkeys = len(keys)
		}
	}
	t.passkeys.mu.Unlock()

	families := map[string]bool{}
	newest := map[string]time.Time{}
	visit := func(_ string, e grantEntry, _ time.Time) {
		id := e.grant.Identity
		if e.grant.family == "" {
			return
		}
		h := holder(id.Subject)
		if !families[e.grant.family] {
			families[e.grant.family] = true
			h.Grants++
		}
		if e.issued.After(newest[id.Subject]) {
			newest[id.Subject] = e.issued
			h.Email = id.Email
			h.Name, _ = id.Claims["name"].(string)
		}
	}
	now := t.now()
	t.access.each(now, visit)
	t.refresh.each(now, visit)

	holders := make([]Holder, 0, len(bySubject))
	for _, h := range bySubject {
		holders = append(holders, *h)
	}
	slices.SortFunc(holders, func(a, b Holder) int { return strings.Compare(a.Subject, b.Subject) })
	return holders
}
