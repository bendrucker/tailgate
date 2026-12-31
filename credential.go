package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
)

const (
	// credentialName is the token key's systemd credential, so
	// LoadCredentialEncrypted=tailgate-token-key finds it in
	// /etc/credstore.encrypted.
	credentialName = "tailgate-token-key"
	// generationFileName holds the credential anchor's generation beside
	// tokens.json, since a systemd credential is read-only to the service.
	generationFileName = "tokens.generation"
)

// credentialAnchor is the token file's auth.Anchor under systemd: the key is
// an encrypted credential systemd decrypts for this unit alone, and the
// generation is a file in state_dir.
type credentialAnchor struct {
	key        []byte
	path       string
	generation uint64
}

// credentialKeyPath reports the token key's path when systemd passed it to
// this process, and false otherwise.
func credentialKeyPath() (string, bool) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", false
	}
	path := filepath.Join(dir, credentialName)
	if _, err := os.Stat(path); err != nil { //nolint:gosec // systemd sets CREDENTIALS_DIRECTORY.
		return "", false
	}
	return path, true
}

// openCredentialAnchor reads the key at keyPath and the generation file in
// stateDir. The key is never created here: only root can encrypt a credential,
// so a missing or short one is the operator's to fix.
func openCredentialAnchor(keyPath, stateDir string) (*credentialAnchor, error) {
	key, err := readCredential(keyPath)
	if err != nil {
		return nil, err
	}
	if len(key) != auth.AnchorKeySize {
		return nil, fmt.Errorf("credential %s holds %d bytes, want %d", credentialName, len(key), auth.AnchorKeySize)
	}
	a := &credentialAnchor{key: key, path: filepath.Join(stateDir, generationFileName)}
	raw, err := readOwnerOnly(a.path, "the token file's generation")
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	a.generation, err = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", a.path, err)
	}
	return a, nil
}

// readCredential reads the key systemd placed for this unit. systemd makes it
// 0440, owned by root and readable by the unit's group, inside a directory
// only the unit can enter, so only a file other users can read is refused.
func readCredential(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		return nil, fmt.Errorf("%s is mode %#o, readable by other users, and it holds the token key", path, perm)
	}
	return os.ReadFile(path) //nolint:gosec // path is in systemd's credentials directory.
}

func readOwnerOnly(path, holds string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := config.OwnerOnly(path, info, holds); err != nil {
		return nil, err
	}
	return os.ReadFile(path) //nolint:gosec // path is under state_dir.
}

func (a *credentialAnchor) Key() []byte { return a.key }

func (a *credentialAnchor) Generation() uint64 { return a.generation }

// SetGeneration replaces the generation file by rename. A crash leaves the old
// or the new value, never a torn one.
func (a *credentialAnchor) SetGeneration(generation uint64) error {
	dir := filepath.Dir(a.path)
	tmp, err := os.CreateTemp(dir, generationFileName+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(strconv.FormatUint(generation, 10) + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), a.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // dir is state_dir.
		_ = d.Sync()
		d.Close()
	}
	a.generation = generation
	return nil
}
