package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/bendrucker/tailgate/internal/config"
)

// stateFileVersion names the layout of the state file. A file of any other
// version is refused rather than guessed at, which costs its clients one
// consent.
const stateFileVersion = 1

// stateFile is the token tables as they sit on disk. Every token appears only
// as its SHA-256 digest, so nothing in the file can be presented as a bearer.
type stateFile struct {
	Version  int              `json:"version"`
	Access   []grantRecord    `json:"access"`
	Refresh  []grantRecord    `json:"refresh"`
	Consumed []consumedRecord `json:"consumed"`
	Revoked  []revokedRecord  `json:"revoked"`
}

// grantRecord is one access or refresh token's entry.
type grantRecord struct {
	Digest     string         `json:"digest"`
	Subject    string         `json:"sub"`
	Email      string         `json:"email,omitempty"`
	Claims     map[string]any `json:"claims,omitempty"`
	ClientID   string         `json:"client_id"`
	Resource   string         `json:"resource"`
	Scopes     []string       `json:"scopes"`
	Grant      string         `json:"grant"`
	GrantStart time.Time      `json:"grant_start"`
	Issued     time.Time      `json:"issued"`
	Expires    time.Time      `json:"expires"`
}

// consumedRecord is a rotated refresh token, kept so a second presentation is
// recognized as reuse.
type consumedRecord struct {
	Digest  string    `json:"digest"`
	Grant   string    `json:"grant"`
	Expires time.Time `json:"expires"`
}

// revokedRecord is a revoked grant, kept until no token of it could still be
// issued.
type revokedRecord struct {
	Grant   string    `json:"grant"`
	Expires time.Time `json:"expires"`
}

// stateStore reads the tables from a file at startup and writes them after
// every change. A failure either way is reported to onError and never stops
// tailgate: an unreadable file starts the tables empty, which is the old
// in-memory behavior, and a failed write leaves the previous file in place.
type stateStore struct {
	path    string
	onError func(error)
}

func (s *stateStore) report(err error) {
	if s.onError != nil {
		s.onError(err)
	}
}

// load reads the file. A missing file is the first start and yields an empty
// state. A file readable beyond its owner is refused unread, the same rule the
// state directory around it is held to.
func (s *stateStore) load() (stateFile, error) {
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return stateFile{Version: stateFileVersion}, nil
	}
	if err != nil {
		return stateFile{}, fmt.Errorf("auth: stat token file: %w", err)
	}
	if err := config.OwnerOnly("token file "+s.path, info.Mode(), "the digest of every live token"); err != nil {
		return stateFile{}, fmt.Errorf("auth: %w", err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return stateFile{}, fmt.Errorf("auth: read token file: %w", err)
	}
	var file stateFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return stateFile{}, fmt.Errorf("auth: parse token file %s: %w", s.path, err)
	}
	if file.Version != stateFileVersion {
		return stateFile{}, fmt.Errorf("auth: token file %s is version %d, want %d", s.path, file.Version, stateFileVersion)
	}
	return file, nil
}

// save replaces the file with state. The write goes to a temporary file in the
// same directory and is renamed over the old one, so a crash mid-write leaves
// the previous tables rather than a truncated file. os.CreateTemp creates the
// file 0600.
func (s *stateStore) save(state stateFile) error {
	state.Version = stateFileVersion
	raw, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("auth: encode token file: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".*")
	if err != nil {
		return fmt.Errorf("auth: write token file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("auth: write token file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("auth: write token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("auth: write token file: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return fmt.Errorf("auth: write token file: %w", err)
	}
	return nil
}

func encodeDigest(digest string) string {
	return base64.RawStdEncoding.EncodeToString([]byte(digest))
}

func decodeDigest(encoded string) (string, error) {
	digest, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(digest) != 32 {
		return "", errors.New("auth: token file holds a malformed digest")
	}
	return string(digest), nil
}

func grantRecordOf(digest string, e grantEntry) grantRecord {
	return grantRecord{
		Digest:     encodeDigest(digest),
		Subject:    e.grant.Identity.Subject,
		Email:      e.grant.Identity.Email,
		Claims:     e.grant.Identity.Claims,
		ClientID:   e.grant.ClientID,
		Resource:   e.grant.Resource,
		Scopes:     e.grant.Scopes,
		Grant:      e.grant.family,
		GrantStart: e.grant.familyStart,
		Issued:     e.issued,
		Expires:    e.expires,
	}
}

func (r grantRecord) entry() (string, grantEntry, error) {
	digest, err := decodeDigest(r.Digest)
	if err != nil {
		return "", grantEntry{}, err
	}
	if r.Grant == "" {
		return "", grantEntry{}, errors.New("auth: token file holds a token with no grant")
	}
	claims := r.Claims
	if claims == nil {
		claims = map[string]any{}
	}
	return digest, grantEntry{
		grant: Grant{
			Identity:    Identity{Subject: r.Subject, Email: r.Email, Claims: claims},
			ClientID:    r.ClientID,
			Resource:    r.Resource,
			Scopes:      r.Scopes,
			family:      r.Grant,
			familyStart: r.GrantStart,
		},
		issued:  r.Issued,
		expires: r.Expires,
	}, nil
}
