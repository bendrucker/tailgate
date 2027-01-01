package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type errorLog struct{ errs []error }

func (l *errorLog) report(err error) { l.errs = append(l.errs, err) }

// testAnchor is an Anchor in memory. It outlives the Tokens built on it, the
// way the keychain outlives a restart.
type testAnchor struct {
	key        []byte
	generation uint64
	// fail, when set, refuses SetGeneration.
	fail error
}

func newTestAnchor() *testAnchor {
	return &testAnchor{key: bytes.Repeat([]byte{7}, AnchorKeySize)}
}

func (a *testAnchor) Key() []byte        { return a.key }
func (a *testAnchor) Generation() uint64 { return a.generation }
func (a *testAnchor) SetGeneration(g uint64) error {
	if a.fail != nil {
		return a.fail
	}
	a.generation = g
	return nil
}

var (
	anchorsMu sync.Mutex
	anchors   = map[string]*testAnchor{}
)

// anchorFor returns the one anchor for path, so each restart in a test finds
// the anchor the previous one left.
func anchorFor(path string) *testAnchor {
	anchorsMu.Lock()
	defer anchorsMu.Unlock()
	if a, ok := anchors[path]; ok {
		return a
	}
	a := newTestAnchor()
	anchors[path] = a
	return a
}

func stateTokens(t *testing.T, path string, clock *testClock, log *errorLog) *Tokens {
	t.Helper()
	return NewTokens(WithClock(clock.Now), WithStateFile(path, anchorFor(path), log.report))
}

// A restart keeps every live token: the access token still verifies, the
// refresh token still redeems, and a refresh token rotated before the restart
// is still caught as reuse after it.
func TestTokensStateSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	first := mustIssue(t, before, grant)
	second, err := before.Refresh(first.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	clock.Advance(time.Minute)
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	identity, err := after.Verify(t.Context(), second.AccessToken, testResource)
	if err != nil {
		t.Fatalf("access token after restart: %v", err)
	}
	if identity.Subject != grant.Identity.Subject || identity.Claims["name"] != "A Person" {
		t.Errorf("identity after restart = %+v", identity)
	}
	if _, err := after.Refresh(first.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrRefreshTokenLeaked) {
		t.Fatalf("rotated refresh token after restart: %v, want reuse", err)
	}
	if _, err := after.Verify(t.Context(), second.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reuse after restart left the family's access token live: %v", err)
	}
}

// The file holds digests, so a copy of it yields nothing a client could
// present, and it is readable by its owner alone.
func TestTokensStateFileHoldsNoTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	tokens := stateTokens(t, path, clock, &log)
	issued := mustIssue(t, tokens, testGrant())

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	for name, token := range map[string]string{"access": issued.AccessToken, "refresh": issued.RefreshToken} {
		if strings.Contains(string(raw), token) {
			t.Errorf("state file holds the %s token", name)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("state file mode = %o, want 600", mode)
	}
}

// A revocation is written too, so a grant revoked before a restart stays
// revoked after it, and the redemption that raced it cannot issue.
func TestTokensRevocationSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	issued := mustIssue(t, before, grant)
	redeemed, err := before.redeem(issued.RefreshToken, grant.ClientID, nil)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	if err := before.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if _, err := after.Issue(redeemed.Grant); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Issue for a grant revoked before the restart = %v, want ErrInvalidToken", err)
	}
	if grants := after.Grants(grant.Identity.Subject); len(grants) != 0 {
		t.Errorf("revoked grant still listed: %+v", grants)
	}
}

// A file whose mode lets others read it is refused unread, and the tables
// start empty.
func TestTokensStateFileRefusedWhenReadableByOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	issued := mustIssue(t, stateTokens(t, path, clock, &log), testGrant())
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 {
		t.Fatalf("errors = %v, want the mode refusal", log.errs)
	}
	info, err := os.Stat(path + asideSuffix)
	if err != nil {
		t.Fatalf("stat moved-aside file: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("moved-aside file mode = %o, want 600", mode)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token from a refused file verified: %v", err)
	}
}

// A file another user owns is refused unread whatever its mode: its owner can
// rewrite it or open its mode at will.
func TestTokensStateFileRefusedWhenOwnedByAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown to another user needs root")
	}
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	issued := mustIssue(t, stateTokens(t, path, clock, &log), testGrant())
	if err := os.Chown(path, 65534, -1); err != nil {
		t.Fatalf("chown: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "owned by uid 65534") {
		t.Fatalf("errors = %v, want the ownership refusal", log.errs)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token from a refused file verified: %v", err)
	}
}

func TestTokensStateFileRefusesOtherVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var log errorLog
	stateTokens(t, path, newTestClock(), &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "version 1") {
		t.Errorf("errors = %v, want a version refusal", log.errs)
	}
}

// Tokens that expired while tailgate was stopped are not restored.
func TestTokensStateDropsWhatExpiredWhileStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	grant := testGrant()
	issued := mustIssue(t, stateTokens(t, path, clock, &log), grant)

	clock.Advance(DefaultAccessTokenTTL)
	after := stateTokens(t, path, clock, &log)
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("expired access token verified after restart: %v", err)
	}
	if _, err := after.Refresh(issued.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("live refresh token after restart: %v", err)
	}
}

// A write that fails leaves the file from before it, and the anchor moves
// past that file, so a grant revoked in memory stays revoked across a restart
// while the passkeys the file held are still enrolled.
func TestTokensFailedWriteKeepsPasskeysAndRevocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	issued := mustIssue(t, before, grant)
	if err := before.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	before.store.createTemp = func(string, string) (*os.File, error) { return nil, errors.New("disk full") }

	if err := before.RevokeGrant(issued.GrantID()); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("RevokeGrant = %v, want the failed write", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("state file after a failed write: %v, want it kept", err)
	}
	if len(log.errs) != 1 {
		t.Errorf("errors = %v, want the failed write reported once", log.errs)
	}
	// A second failure moves the anchor further past the file, which must
	// not cost the passkeys either.
	if err := before.EnrollPasskey("bob", testPasskey("two", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}

	log.errs = nil
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "older copy") {
		t.Errorf("errors = %v, want the older file reported", log.errs)
	}
	if _, err := after.Refresh(issued.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("refresh token of a revoked grant after restart: %v, want ErrInvalidToken", err)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("access token of a revoked grant after restart: %v, want ErrInvalidToken", err)
	}
	if got := after.Passkeys("alice"); len(got) != 1 || string(got[0].ID) != "one" {
		t.Errorf("Passkeys(alice) after restart = %v, want the one the file held", got)
	}
	if got := after.Passkeys("bob"); len(got) != 0 {
		t.Errorf("Passkeys(bob) after restart = %v, want none: the write that held it failed", got)
	}

	// The next write that succeeds is current again and loads whole.
	reissued := mustIssue(t, after, grant)
	log.errs = nil
	again := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors after a successful write: %v", log.errs)
	}
	if _, err := again.Verify(t.Context(), reissued.AccessToken, testResource); err != nil {
		t.Errorf("access token after a successful write: %v", err)
	}
	if got := again.Passkeys("alice"); len(got) != 1 {
		t.Errorf("Passkeys(alice) after a successful write = %v", got)
	}
}

// A redemption is written with the pair the following Issue mints, so a crash
// between the two leaves the client's refresh token working rather than
// revoking the grant as reused.
func TestTokensRefreshSurvivesCrashBeforeIssue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	issued := mustIssue(t, before, grant)
	if _, err := before.redeem(issued.RefreshToken, grant.ClientID, nil); err != nil {
		t.Fatalf("Redeem: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if _, err := after.Refresh(issued.RefreshToken, grant.ClientID, nil); err != nil {
		t.Errorf("refresh token redeemed before a crash, presented again after it: %v", err)
	}
}

// A file that cannot be parsed is moved aside rather than overwritten by the
// next write.
func TestTokensUnreadableFileMovedAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	clock := newTestClock()
	var log errorLog
	tokens := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 {
		t.Fatalf("errors = %v, want the parse failure", log.errs)
	}
	mustIssue(t, tokens, testGrant())

	raw, err := os.ReadFile(path + asideSuffix)
	if err != nil {
		t.Fatalf("read moved-aside file: %v", err)
	}
	if string(raw) != "{not json" {
		t.Errorf("moved-aside file = %q, want the unreadable original", raw)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("state file after the next write: %v", err)
	}
}

// Temporary files a crash left mid-write are removed at startup.
func TestTokensStaleTempFilesRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	stale := path + tempSuffix + "123"
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var log errorLog
	stateTokens(t, path, newTestClock(), &log)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale temp file after startup: %v, want it removed", err)
	}
}

// rewriteTables applies edit to the file's tables and writes them back with
// the MAC as it was, the way a writer without the key would.
func rewriteTables(t *testing.T, path string, edit func(*stateFile)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("parse state file: %v", err)
	}
	var tables stateFile
	if err := json.Unmarshal(env.Tables, &tables); err != nil {
		t.Fatalf("parse tables: %v", err)
	}
	edit(&tables)
	if env.Tables, err = json.Marshal(tables); err != nil {
		t.Fatalf("encode tables: %v", err)
	}
	if raw, err = json.Marshal(env); err != nil {
		t.Fatalf("encode state file: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
}

// A record planted for a token the writer chose verifies nothing: its digest
// is not the keyed one, and the edit breaks the file's MAC.
func TestTokensStateFileRefusesPlantedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	mustIssue(t, stateTokens(t, path, clock, &log), testGrant())

	planted := "planted-token-of-the-writers-choosing"
	sum := sha256.Sum256([]byte(planted))
	rewriteTables(t, path, func(tables *stateFile) {
		record := tables.Access[0]
		record.Digest = base64.RawStdEncoding.EncodeToString(sum[:])
		record.Subject = "someone-else"
		tables.Access = append(tables.Access, record)
	})

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "MAC") {
		t.Fatalf("errors = %v, want a MAC refusal", log.errs)
	}
	if _, err := after.Verify(t.Context(), planted, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("planted token verified: %v", err)
	}
	if _, err := os.Stat(path + asideSuffix); err != nil {
		t.Errorf("altered file not moved aside: %v", err)
	}
}

// A file written under another key, such as one whose keychain item was
// deleted, is refused.
func TestTokensStateFileRefusesAnotherKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	issued := mustIssue(t, stateTokens(t, path, clock, &log), testGrant())

	other := newTestAnchor()
	other.key = bytes.Repeat([]byte{8}, AnchorKeySize)
	other.generation = anchorFor(path).generation
	after := NewTokens(WithClock(clock.Now), WithStateFile(path, other, log.report))
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "MAC") {
		t.Fatalf("errors = %v, want a MAC refusal", log.errs)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token from a file under another key verified: %v", err)
	}
}

// A copy of the file taken before a revocation, restored after it, is refused,
// so the revoked grant stays revoked.
func TestTokensStateFileRefusesOlderCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	grant := testGrant()
	issued := mustIssue(t, before, grant)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if err := before.RevokeGrant(issued.GrantID()); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if err := os.WriteFile(path, backup, 0o600); err != nil {
		t.Fatalf("restore backup: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "older copy") {
		t.Fatalf("errors = %v, want a refusal of the older copy", log.errs)
	}
	if _, err := after.Refresh(issued.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("revoked grant's refresh token after restoring a backup: %v, want ErrInvalidToken", err)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("revoked grant's access token after restoring a backup: %v, want ErrInvalidToken", err)
	}
}

// A file further ahead of the anchor than one interrupted write explains
// belongs to some other anchor, and none of it is read.
func TestTokensStateFileFarAheadOfAnchorRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	issued := mustIssue(t, before, testGrant())
	if err := before.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	anchorFor(path).generation = 0

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "do not belong together") {
		t.Fatalf("errors = %v, want a refusal of the file ahead of its anchor", log.errs)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("token from a refused file verified: %v", err)
	}
	if got := after.Passkeys("alice"); len(got) != 0 {
		t.Errorf("passkey from a refused file loaded: %v", got)
	}
}

// When the write left its file and only recording the generation failed,
// recording it on the second attempt makes that file the current one, and it
// loads whole.
func TestTokensGenerationRecordedOnSecondAttemptKeepsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	anchor := &flakyAnchor{testAnchor: newTestAnchor()}
	tokens := NewTokens(WithClock(clock.Now), WithStateFile(path, anchor, log.report))
	grant := testGrant()
	issued := mustIssue(t, tokens, grant)
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	anchor.refusals = 1

	if err := tokens.RevokeGrant(issued.GrantID()); err == nil {
		t.Fatal("RevokeGrant = nil, want the unrecorded generation")
	}
	log.errs = nil
	after := NewTokens(WithClock(clock.Now), WithStateFile(path, anchor, log.report))
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	if _, err := after.Refresh(issued.RefreshToken, grant.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("refresh token of a revoked grant after restart: %v, want ErrInvalidToken", err)
	}
	if got := after.Passkeys("alice"); len(got) != 1 {
		t.Errorf("Passkeys(alice) after restart = %v, want the enrolled one", got)
	}
}

// flakyAnchor refuses its next refusals updates and takes the ones after.
type flakyAnchor struct {
	*testAnchor

	refusals int
}

func (a *flakyAnchor) SetGeneration(g uint64) error {
	if a.refusals > 0 {
		a.refusals--
		return errors.New("keychain busy")
	}
	return a.testAnchor.SetGeneration(g)
}

// A crash after the file is written and before its generation is recorded
// leaves the file one generation ahead. It is still the newest file, so it
// loads, and the anchor catches up.
func TestTokensStateFileAheadOfAnchorLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	grant := testGrant()
	issued := mustIssue(t, stateTokens(t, path, clock, &log), grant)
	anchor := anchorFor(path)
	written := anchor.generation
	anchor.generation--

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	if anchor.generation != written {
		t.Errorf("anchor generation = %d, want %d", anchor.generation, written)
	}
	if _, err := after.Verify(t.Context(), issued.AccessToken, testResource); err != nil {
		t.Errorf("access token: %v", err)
	}
}

// When the generation cannot be recorded, the write counts as failed, and
// with the anchor refusing every update nothing can mark a file as old: the
// file is removed, since the one before it would otherwise still load.
func TestTokensUnrecordedGenerationRemovesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	tokens := stateTokens(t, path, clock, &log)
	issued := mustIssue(t, tokens, testGrant())
	anchorFor(path).fail = errors.New("keychain locked")

	if err := tokens.RevokeGrant(issued.GrantID()); err == nil || !strings.Contains(err.Error(), "keychain locked") {
		t.Fatalf("RevokeGrant = %v, want the unrecorded generation", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state file after an unrecorded generation: %v, want it removed", err)
	}
}

// A file written by a build that recorded scopes and the approving node still
// loads under the same key: the fields it no longer knows are ignored, and
// the identity a token verifies to carries only the claims policy can match.
func TestTokensStateFileFromEarlierBuildLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	issued := mustIssue(t, stateTokens(t, path, clock, &log), testGrant())

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("parse state file: %v", err)
	}
	var tables map[string][]map[string]any
	if err := json.Unmarshal(env.Tables, &tables); err != nil {
		t.Fatalf("parse tables: %v", err)
	}
	for _, name := range []string{"access", "refresh"} {
		for _, record := range tables[name] {
			record["scopes"] = []string{"openid", "email"}
			record["claims"].(map[string]any)["node"] = "laptop.example.ts.net."
			record["claims"].(map[string]any)["scope"] = "openid email"
		}
	}
	if env.Tables, err = json.Marshal(tables); err != nil {
		t.Fatalf("encode tables: %v", err)
	}
	store := newStateStore(path, anchorFor(path), nil)
	env.MAC = base64.RawStdEncoding.EncodeToString(store.mac(env.Version, env.Generation, env.Tables))
	if raw, err = json.Marshal(env); err != nil {
		t.Fatalf("encode state file: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	id, err := after.Verify(t.Context(), issued.AccessToken, testResource)
	if err != nil {
		t.Fatalf("Verify after loading an earlier file: %v", err)
	}
	for _, claim := range []string{"node", "scope", "groups"} {
		if _, ok := id.Claims[claim]; ok {
			t.Errorf("identity carries %q from the earlier file: %v", claim, id.Claims)
		}
	}
}

// A lifetime shortened across a restart ends the grants already past it.
func TestTokensRestartAppliesFamilyLifetime(t *testing.T) {
	const day = 24 * time.Hour
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	open := func(lifetime time.Duration) *Tokens {
		return NewTokens(WithClock(clock.Now), WithStateFile(path, anchorFor(path), log.report), WithRefreshFamilyLifetime(lifetime))
	}
	before := open(0)
	old := mustIssue(t, before, testGrant())
	clock.Advance(20 * day)
	recent := mustIssue(t, before, testGrant())
	rotated, err := before.Refresh(old.RefreshToken, testGrant().ClientID, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	clock.Advance(15 * day)
	after := open(30 * day)
	if _, err := after.Refresh(rotated.RefreshToken, testGrant().ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Refresh of a 35-day-old grant = %v, want %v", err, ErrInvalidToken)
	}
	if _, err := after.Refresh(recent.RefreshToken, testGrant().ClientID, nil); err != nil {
		t.Errorf("Refresh of a 15-day-old grant: %v", err)
	}
	if len(log.errs) > 0 {
		t.Errorf("state errors: %v", log.errs)
	}
}

// An idle lifetime shortened across a restart applies to the tokens already
// issued, each resource by its own.
func TestTokensRestartAppliesIdleLifetime(t *testing.T) {
	const day = 24 * time.Hour
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	tight, loose := testGrant(), testGrant()
	loose.Resource += "-loose"
	before := NewTokens(WithClock(clock.Now), WithStateFile(path, anchorFor(path), log.report))
	idle, kept := mustIssue(t, before, tight), mustIssue(t, before, loose)

	clock.Advance(2 * day)
	after := NewTokens(WithClock(clock.Now), WithStateFile(path, anchorFor(path), log.report), WithRefreshTokenTTL(func(resource string) time.Duration {
		if resource == loose.Resource {
			return 7 * day
		}
		return day
	}))
	if _, err := after.Refresh(idle.RefreshToken, tight.ClientID, nil); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Refresh after two idle days under a one-day lifetime = %v, want %v", err, ErrInvalidToken)
	}
	if _, err := after.Refresh(kept.RefreshToken, loose.ClientID, nil); err != nil {
		t.Errorf("Refresh after two idle days under a seven-day lifetime: %v", err)
	}
	if len(log.errs) > 0 {
		t.Errorf("state errors: %v", log.errs)
	}
}

// Where a grant was approved from stays with it through a refresh and a restart,
// and a file written before that was recorded loads without it.
func TestTokensKeepTheApprovalOrigin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		origin Origin
	}{
		{name: "device", origin: Origin{Device: Device{ID: "nLaptopCNTRL", Name: "laptop", Added: time.Date(2026, time.March, 4, 9, 0, 0, 0, time.UTC)}}},
		{name: "passkey only", origin: Origin{PasskeyOnly: true, Addr: "2001:db8::7"}},
		{name: "passkey only with no address", origin: Origin{PasskeyOnly: true}},
		{name: "not recorded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tokens.json")
			clock := newTestClock()
			var log errorLog
			before := stateTokens(t, path, clock, &log)
			grant := testGrant()
			grant.Identity.Origin = tc.origin
			issued := mustIssue(t, before, grant)
			if _, err := before.Refresh(issued.RefreshToken, grant.ClientID, nil); err != nil {
				t.Fatalf("Refresh: %v", err)
			}

			grants := stateTokens(t, path, clock, &log).Grants(grant.Identity.Subject)
			if len(grants) != 1 || grants[0].Origin != tc.origin {
				t.Errorf("grants after restart = %+v, want one from %+v", grants, tc.origin)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(raw), `"origin"`); got != (tc.origin != Origin{}) {
				t.Errorf("file holds an origin = %v, want %v", got, !got)
			}
		})
	}
}
