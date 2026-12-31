package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
)

// writeCredential puts key in a fresh credentials directory, as systemd does
// for LoadCredentialEncrypted=, and points CREDENTIALS_DIRECTORY at it.
func writeCredential(t *testing.T, key []byte, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, credentialName)
	if err := os.WriteFile(path, key, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	return path
}

// A restart reads back the credential's key and the newest generation.
func TestCredentialAnchorKeepsGeneration(t *testing.T) {
	key := bytes.Repeat([]byte{7}, auth.AnchorKeySize)
	writeCredential(t, key, 0o440)
	node := config.Node{StateDir: t.TempDir()}

	first, err := openTokenAnchor(node)
	if err != nil {
		t.Fatalf("openTokenAnchor: %v", err)
	}
	if _, ok := first.(*credentialAnchor); !ok {
		t.Fatalf("anchor is %T, want the credential anchor", first)
	}
	if !bytes.Equal(first.Key(), key) || first.Generation() != 0 {
		t.Fatalf("new anchor: same key %t, generation %d", bytes.Equal(first.Key(), key), first.Generation())
	}
	if err := first.SetGeneration(41); err != nil {
		t.Fatalf("SetGeneration: %v", err)
	}
	info, err := os.Stat(filepath.Join(node.StateDir, generationFileName))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("generation file is mode %#o, want 0600", perm)
	}

	second, err := openTokenAnchor(node)
	if err != nil {
		t.Fatalf("openTokenAnchor again: %v", err)
	}
	if second.Generation() != 41 {
		t.Errorf("reopened generation %d, want 41", second.Generation())
	}
}

func TestCredentialAnchorRefuses(t *testing.T) {
	tests := []struct {
		name string
		key  []byte
		mode os.FileMode
	}{
		{name: "short key", key: []byte("short"), mode: 0o400},
		{name: "world readable key", key: bytes.Repeat([]byte{1}, auth.AnchorKeySize), mode: 0o444},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeCredential(t, tt.key, tt.mode)
			if _, err := openCredentialAnchor(path, t.TempDir()); err == nil {
				t.Fatal("openCredentialAnchor succeeded")
			}
		})
	}
}

// Without the credential, the keychain is tried, as before.
func TestTokenAnchorWithoutCredential(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	if _, ok := credentialKeyPath(); ok {
		t.Fatal("credentialKeyPath found a credential in an empty directory")
	}
}
