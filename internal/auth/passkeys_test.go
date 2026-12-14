package auth

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func testPasskey(id string, count uint32) Passkey {
	return Passkey{ID: []byte(id), PublicKey: []byte("key-" + id), SignCount: count, BackupEligible: true}
}

// Only a person's first passkey enrolls without proof of an existing one, so
// a program on their device cannot add a key of its own beside theirs.
func TestEnrollPasskeyOnlyFirst(t *testing.T) {
	tokens := NewTokens()
	if got := tokens.Passkeys("alice"); len(got) != 0 {
		t.Fatalf("Passkeys before enrollment = %v", got)
	}
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	if err := tokens.EnrollPasskey("alice", testPasskey("two", 2)); !errors.Is(err, ErrPasskeyEnrolled) {
		t.Fatalf("second EnrollPasskey = %v, want ErrPasskeyEnrolled", err)
	}
	if err := tokens.EnrollPasskey("bob", testPasskey("three", 3)); err != nil {
		t.Fatalf("another person's EnrollPasskey: %v", err)
	}
	got := tokens.Passkeys("alice")
	if len(got) != 1 || string(got[0].ID) != "one" {
		t.Fatalf("Passkeys(alice) = %v, want only the first", got)
	}
}

func TestUpdatePasskey(t *testing.T) {
	tokens := NewTokens()
	if err := tokens.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	if err := tokens.UpdatePasskey("alice", testPasskey("one", 2)); err != nil {
		t.Fatalf("UpdatePasskey: %v", err)
	}
	if got := tokens.Passkeys("alice")[0]; got.SignCount != 2 || string(got.PublicKey) != "key-one" {
		t.Errorf("passkey after update = %+v, want count 2 and the enrolled key", got)
	}
	for _, tc := range []struct{ subject, id string }{{"alice", "other"}, {"bob", "one"}} {
		if err := tokens.UpdatePasskey(tc.subject, testPasskey(tc.id, 0)); !errors.Is(err, ErrPasskeyUnknown) {
			t.Errorf("UpdatePasskey(%s, %s) = %v, want ErrPasskeyUnknown", tc.subject, tc.id, err)
		}
	}
}

// Passkeys share the state file with the grants, so they survive a restart
// and a planted one fails the file's MAC like any other record.
func TestPasskeysSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	before := stateTokens(t, path, clock, &log)
	if err := before.EnrollPasskey("alice", testPasskey("one", 1)); err != nil {
		t.Fatalf("EnrollPasskey: %v", err)
	}
	after := stateTokens(t, path, clock, &log)
	if len(log.errs) > 0 {
		t.Fatalf("state errors: %v", log.errs)
	}
	got := after.Passkeys("alice")
	if len(got) != 1 || string(got[0].ID) != "one" || string(got[0].PublicKey) != "key-one" || got[0].SignCount != 1 {
		t.Fatalf("Passkeys after restart = %v", got)
	}
	if err := after.EnrollPasskey("alice", testPasskey("two", 0)); !errors.Is(err, ErrPasskeyEnrolled) {
		t.Errorf("enrollment after restart = %v, want ErrPasskeyEnrolled", err)
	}
}

func TestPasskeyPlantedInStateFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	clock := newTestClock()
	var log errorLog
	mustIssue(t, stateTokens(t, path, clock, &log), testGrant())

	rewriteTables(t, path, func(tables *stateFile) {
		tables.Passkeys = append(tables.Passkeys, passkeyRecord{Subject: "alice", ID: []byte("planted"), PublicKey: []byte("planted")})
	})

	after := stateTokens(t, path, clock, &log)
	if len(log.errs) != 1 || !strings.Contains(log.errs[0].Error(), "MAC") {
		t.Fatalf("errors = %v, want a MAC refusal", log.errs)
	}
	if got := after.Passkeys("alice"); len(got) != 0 {
		t.Errorf("planted passkey loaded: %v", got)
	}
}
