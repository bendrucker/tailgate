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

	"github.com/bendrucker/tailgate/internal/resource"
)

var (
	// ErrInvalidToken means the bearer failed verification: absent, unknown,
	// expired, or not issued for the requested resource. Handlers map it to
	// 401 with a WWW-Authenticate challenge.
	ErrInvalidToken = errors.New("auth: invalid token")
	// ErrInsufficientScope means the token verified but was not granted a scope
	// tailgate requires. RFC 6750 section 3.1 answers it with 403: the
	// credential is good, and re-authenticating under the same grant yields
	// the same token. It deliberately does not wrap ErrInvalidToken: a
	// handler that tested for the wrapped sentinel first would answer 401 to
	// an insufficiently scoped token.
	ErrInsufficientScope = errors.New("auth: insufficient scope")
	// ErrUnavailable means verification could not run at all: the caller's
	// token may be fine, tailgate just cannot prove it. Handlers map it to
	// 503, never to a 401 challenge and never to an allow.
	ErrUnavailable = errors.New("auth: verification unavailable")
	// ErrRefreshTokenLeaked means a refresh token was presented after it had
	// been rotated, or by a client it was not issued to. Either way someone
	// other than its owner holds it, and Redeem has revoked every token
	// descended from its grant. It wraps ErrInvalidToken.
	ErrRefreshTokenLeaked = fmt.Errorf("%w: refresh token leaked", ErrInvalidToken)
)

const (
	// DefaultAccessTokenTTL is how long an access token verifies. Revoking a
	// grant ends its access tokens at once, so the lifetime bounds a client
	// that stops refreshing.
	DefaultAccessTokenTTL = time.Hour
	// DefaultRefreshTokenTTL is how long a refresh token can be redeemed. Each
	// redemption rotates it, so the lifetime bounds an idle client.
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
	// DefaultRefreshFamilyLifetime is how long a grant can keep refreshing
	// after its code was redeemed. Rotation renews the refresh lifetime each
	// time, so without it a stolen lineage would refresh forever.
	DefaultRefreshFamilyLifetime = 90 * 24 * time.Hour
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
	Scopes   []string
	// family names every token pair descended from one authorization code,
	// through any number of refreshes. Issue mints it for a grant that has
	// none, and a redeemed grant carries it forward, so revoking a family
	// reaches the pairs a refresh rotated in after the code was redeemed.
	family string
	// familyStart is when Issue minted family. No refresh token in the family
	// outlives it by more than the family lifetime.
	familyStart time.Time
}

// Redemption is a consumed refresh token's grant, ready to Issue again.
type Redemption struct {
	Grant Grant
	// Untracked means the table of consumed refresh tokens was full, so a
	// later presentation of this one will not be caught as reuse.
	Untracked bool
}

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
	digestKey      []byte
	accessTTL      time.Duration
	refreshTTL     time.Duration
	familyLifetime time.Duration
	required       []string
	access         *tokenCache[grantEntry]
	refresh        *tokenCache[grantEntry]
	// consumed maps a rotated refresh token's digest to its family, so a
	// second presentation is recognized as reuse rather than as an unknown
	// token. Entries are never evicted: a family rotating in a loop could
	// otherwise push out the record that would catch it.
	consumed *tokenCache[string]
	// revoked holds each revoked grant until no token of it could still be
	// issued, so an Issue racing the revocation removes its own pair.
	revoked *tokenCache[struct{}]
	// passkeys approve consent. They live here so the state file's
	// integrity covers them along with the grants they approve.
	passkeys passkeys
	// store is nil when the tables live in memory only. saving serializes
	// snapshots, so the file never moves back to an older state than one
	// already written.
	store  *stateStore
	saving sync.Mutex
}

type TokensOption func(*tokensOptions)

type tokensOptions struct {
	now                   func() time.Time
	accessTTL             time.Duration
	refreshTTL            time.Duration
	familyLifetime        time.Duration
	accessTokens          int
	refreshTokens         int
	consumedRefreshTokens int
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

func WithAccessTokenTTL(d time.Duration) TokensOption {
	return func(o *tokensOptions) { o.accessTTL = d }
}

func WithRefreshTokenTTL(d time.Duration) TokensOption {
	return func(o *tokensOptions) { o.refreshTTL = d }
}

// WithRefreshFamilyLifetime caps how long after a code is redeemed the grant
// can still be refreshed.
func WithRefreshFamilyLifetime(d time.Duration) TokensOption {
	return func(o *tokensOptions) { o.familyLifetime = d }
}

// WithStateFile keeps the token tables in the file at path, read at
// construction and rewritten after every issue and revocation. anchor holds
// the key that digests tokens and authenticates the file, and the generation
// that refuses an older copy of it. onError hears every read or write failure,
// none of which stops issuing: an unreadable, altered, or older file is moved
// aside and the tables start empty, and a failed write removes the file, so a
// restart can lose grants but never revive a revoked one.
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

func NewTokens(opts ...TokensOption) *Tokens {
	o := tokensOptions{
		now:                   time.Now,
		accessTTL:             DefaultAccessTokenTTL,
		refreshTTL:            DefaultRefreshTokenTTL,
		familyLifetime:        DefaultRefreshFamilyLifetime,
		accessTokens:          defaultAccessTokens,
		refreshTokens:         defaultRefreshTokens,
		consumedRefreshTokens: defaultConsumedRefreshTokens,
	}
	for _, opt := range opts {
		opt(&o)
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.accessTTL <= 0 {
		o.accessTTL = DefaultAccessTokenTTL
	}
	if o.refreshTTL <= 0 {
		o.refreshTTL = DefaultRefreshTokenTTL
	}
	if o.familyLifetime <= 0 {
		o.familyLifetime = DefaultRefreshFamilyLifetime
	}
	t := &Tokens{
		now:            o.now,
		digestKey:      randomKey(),
		accessTTL:      o.accessTTL,
		refreshTTL:     o.refreshTTL,
		familyLifetime: o.familyLifetime,
		required:       resource.RequiredScopes(),
		access:         newTokenCache[grantEntry](o.accessTokens),
		refresh:        newTokenCache[grantEntry](o.refreshTokens),
		consumed:       newTokenCache[string](o.consumedRefreshTokens),
		revoked:        newTokenCache[struct{}](defaultRevokedGrants),
		passkeys:       passkeys{people: map[string][]Passkey{}},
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
// it.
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
			table.put(digest, entry, entry.expires, now)
		}
	}
	restoreGrants(state.Access, t.access)
	restoreGrants(state.Refresh, t.refresh)
	for _, record := range state.Consumed {
		digest, err := decodeDigest(record.Digest)
		if err != nil {
			t.store.report(err)
			continue
		}
		t.consumed.add(digest, record.Grant, record.Expires, now)
	}
	for _, record := range state.Revoked {
		t.revoked.add(record.Grant, struct{}{}, record.Expires, now)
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
// failed write is reported, removes the file, and is returned.
func (t *Tokens) persist() error {
	if t.store == nil {
		return nil
	}
	t.saving.Lock()
	defer t.saving.Unlock()
	now := t.now()
	var state stateFile
	t.access.each(now, func(digest string, e grantEntry, _ time.Time) {
		state.Access = append(state.Access, grantRecordOf(digest, e))
	})
	t.refresh.each(now, func(digest string, e grantEntry, _ time.Time) {
		state.Refresh = append(state.Refresh, grantRecordOf(digest, e))
	})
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
	}
	entry := grantEntry{grant: cloneGrant(g), issued: now, expires: now.Add(t.accessTTL)}
	access := newToken()
	t.access.put(t.tokenDigest(access), entry, entry.expires, now)

	entry.expires = now.Add(t.refreshTTL)
	if end := g.familyStart.Add(t.familyLifetime); end.Before(entry.expires) {
		entry.expires = end
	}
	refresh := newToken()
	t.refresh.put(t.tokenDigest(refresh), entry, entry.expires, now)

	if _, revoked := t.revoked.get(g.family, now); revoked {
		t.deleteFamily(g.family)
		return Issued{}, fmt.Errorf("%w: the grant was revoked", ErrInvalidToken)
	}
	_ = t.persist()
	return Issued{AccessToken: access, RefreshToken: refresh, ExpiresIn: t.accessTTL, family: g.family}, nil
}

// Redeem consumes a refresh token and returns the grant it carried, so the
// caller can Issue a fresh pair. The token is single use, and a consumed one
// is remembered until it would have expired. Presenting it again means two
// parties hold it, and the Security BCP (RFC 9700 section 4.14.2) answers by
// revoking the whole family, since tailgate cannot tell which of them is the
// owner. A token presented by a client other than the one it was issued to is
// consumed and its family revoked the same way, since RFC 6749 section 10.4
// treats that as a leaked token. Both refusals wrap ErrRefreshTokenLeaked.
//
// A successful redemption is not written: the Issue that follows writes the
// consumed token with the new pair. Were it written alone, a crash before that
// Issue would leave the client holding only the old token and find it reused
// after the restart.
//
// accept, when not nil, sees the grant before the token is consumed. An error
// from it is returned as is and leaves the token in place, so a request the
// caller refuses for its own parameters can be corrected and retried. Every
// other refusal wraps ErrInvalidToken.
func (t *Tokens) Redeem(refreshToken, clientID string, accept func(Grant) error) (Redemption, error) {
	if err := validateTokenSyntax(refreshToken); err != nil {
		return Redemption{}, err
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
		return Redemption{}, refused
	case ok && entry.grant.ClientID != clientID:
		_ = t.revokeFamily(entry.grant.family)
		return Redemption{}, fmt.Errorf("%w: presented by a client it was not issued to", ErrRefreshTokenLeaked)
	case ok:
		return Redemption{Grant: entry.grant, Untracked: !tracked}, nil
	}
	if family, reused := t.consumed.get(key, now); reused {
		_ = t.revokeFamily(family)
		return Redemption{}, fmt.Errorf("%w: presented again after it was rotated", ErrRefreshTokenLeaked)
	}
	return Redemption{}, fmt.Errorf("%w: unknown, expired, or already used", ErrInvalidToken)
}

// RevokeGrant forgets every token issued under the grant id names, including
// the pairs later refreshes rotated in. The authorization server calls it
// when a code is replayed, which RFC 6749 section 4.1.2 answers by revoking
// what the first redemption issued, and when the person revokes a grant. An
// empty id revokes nothing.
//
// The revocation takes effect in memory whatever happens on disk. The error
// is a failed write of it, after which the file was removed so a restart
// cannot revive the grant, unless the error says that failed too.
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
	// No token of the grant is issued later than its family lifetime after
	// now. When the record is full of live revocations, add refuses and the
	// tokens still go: only an Issue racing this call can survive it.
	t.revoked.add(family, struct{}{}, now.Add(t.familyLifetime), now)
	t.deleteFamily(family)
	return t.persist()
}

func (t *Tokens) deleteFamily(family string) {
	sameFamily := func(e grantEntry) bool { return e.grant.family == family }
	t.access.deleteWhere(sameFamily)
	t.refresh.deleteWhere(sameFamily)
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
// Any verification failure returns ErrInvalidToken, except a token granted
// without a scope tailgate requires, which returns ErrInsufficientScope. A
// call with no resource to check against returns ErrUnavailable, since that
// is a wiring fault rather than a bad credential.
func (t *Tokens) Verify(_ context.Context, token, resourceURL string) (Identity, error) {
	if err := validateTokenSyntax(token); err != nil {
		return Identity{}, err
	}
	if resourceURL == "" {
		return Identity{}, fmt.Errorf("%w: no audience to check the token against", ErrUnavailable)
	}
	entry, ok := t.access.get(t.tokenDigest(token), t.now())
	if !ok {
		return Identity{}, fmt.Errorf("%w: unknown or expired", ErrInvalidToken)
	}
	if entry.grant.Resource != resourceURL {
		return Identity{}, fmt.Errorf("%w: audience does not include %s", ErrInvalidToken, resourceURL)
	}
	if missing := missingScopes(entry.grant.Scopes, t.required); len(missing) > 0 {
		return Identity{}, fmt.Errorf("%w: token was not granted %s", ErrInsufficientScope, strings.Join(missing, " "))
	}
	return entry.identity(), nil
}

// identity builds the caller's identity from the grant. The claim set is
// rebuilt per call from the stored grant, so policy can match on any of it
// and no request shares a map with another.
func (e grantEntry) identity() Identity {
	claims := cloneClaims(e.grant.Identity.Claims)
	claims["sub"] = e.grant.Identity.Subject
	if e.grant.Identity.Email != "" {
		claims["email"] = e.grant.Identity.Email
	}
	claims["scope"] = strings.Join(e.grant.Scopes, " ")
	claims["client_id"] = e.grant.ClientID
	claims["aud"] = e.grant.Resource
	claims["iat"] = e.issued.Unix()
	claims["exp"] = e.expires.Unix()
	return Identity{Subject: e.grant.Identity.Subject, Email: e.grant.Identity.Email, Claims: claims}
}

func cloneGrant(g Grant) Grant {
	g.Identity.Claims = cloneClaims(g.Identity.Claims)
	g.Scopes = slices.Clone(g.Scopes)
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

func missingScopes(granted, required []string) []string {
	var missing []string
	for _, scope := range required {
		if !slices.Contains(granted, scope) {
			missing = append(missing, scope)
		}
	}
	return missing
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
		return fmt.Errorf("%w: empty", ErrInvalidToken)
	}
	if len(token) > maxTokenLength {
		return fmt.Errorf("%w: %d bytes exceeds the %d byte limit", ErrInvalidToken, len(token), maxTokenLength)
	}
	for i := 0; i < len(token); i++ {
		if !isTokenByte(token[i]) {
			return fmt.Errorf("%w: illegal byte at offset %d", ErrInvalidToken, i)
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
