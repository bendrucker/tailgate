package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bendrucker/tailgate/internal/config"
)

// stateFileVersion names the layout of the state file. A file of any other
// version is refused rather than guessed at, which costs its clients one
// consent.
const stateFileVersion = 2

// AnchorKeySize is the length of the key an Anchor holds.
const AnchorKeySize = 32

// Anchor keeps what the state file cannot keep for itself, somewhere a writer
// of the file cannot reach: the key that authenticates the file and keys
// every token digest, and the generation of the newest file written.
//
// The key makes a forged record useless. A record for a token the forger
// chose needs that token's keyed digest, and an edited record breaks the
// file's MAC. The generation makes an old file useless. A file restored from
// a backup carries an older generation, and reading it would revive the
// grants revoked since.
type Anchor interface {
	// Key returns AnchorKeySize bytes. It never changes for the life of the
	// anchor.
	Key() []byte
	// Generation is the generation of the newest file written.
	Generation() uint64
	// SetGeneration records a newer file.
	SetGeneration(generation uint64) error
}

// envelope is the state file as it sits on disk. MAC covers the version, the
// generation, and the exact bytes of Tables, so no part of the file can change
// without the anchor's key.
type envelope struct {
	Version    int             `json:"version"`
	Generation uint64          `json:"generation"`
	Tables     json.RawMessage `json:"tables"`
	MAC        string          `json:"mac"`
}

// stateFile is the token tables. Every token appears only as its keyed
// digest, so nothing in the file can be presented as a bearer.
type stateFile struct {
	Access   []grantRecord    `json:"access"`
	Refresh  []grantRecord    `json:"refresh"`
	Consumed []consumedRecord `json:"consumed"`
	Revoked  []revokedRecord  `json:"revoked"`
	Passkeys []passkeyRecord  `json:"passkeys,omitempty"`
	Names    []nameRecord     `json:"names,omitempty"`
}

// nameRecord is the name a person gave a live grant.
type nameRecord struct {
	Grant string `json:"grant"`
	Name  string `json:"name"`
}

// passkeyRecord is one enrolled passkey. It holds a public key, so the
// record is no secret; the file's MAC is what keeps a planted one out.
type passkeyRecord struct {
	Subject        string `json:"sub"`
	ID             []byte `json:"id"`
	PublicKey      []byte `json:"public_key"`
	SignCount      uint32 `json:"sign_count"`
	BackupEligible bool   `json:"backup_eligible,omitempty"`
}

// grantRecord is one access or refresh token's entry.
type grantRecord struct {
	Digest     string         `json:"digest"`
	Subject    string         `json:"sub"`
	Email      string         `json:"email,omitempty"`
	Claims     map[string]any `json:"claims,omitempty"`
	Origin     Origin         `json:"origin,omitzero"`
	ClientID   string         `json:"client_id"`
	Resource   string         `json:"resource"`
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
// tailgate. An unreadable file is moved aside and the tables start empty. A
// failed write leaves a file older than the tables, which could bring back a
// grant revoked since, so the anchor's generation moves past it: the file is
// current, or older than the anchor, or absent, and a restart can lose grants
// but never revive one. An older file still yields its passkeys. Those are
// only ever added, so an older set revives nothing, and forgetting them would
// let whoever reaches a person's device next enroll as that person.
type stateStore struct {
	path    string
	anchor  Anchor
	fileKey []byte
	onError func(error)
	// createTemp is os.CreateTemp. Tests replace it to fail a write.
	createTemp func(dir, pattern string) (*os.File, error)
}

func newStateStore(path string, anchor Anchor, onError func(error)) *stateStore {
	return &stateStore{
		path:    path,
		anchor:  anchor,
		fileKey: deriveKey(anchor.Key(), "tailgate token file"),
		onError: onError,
	}
}

// deriveKey separates the anchor's key by purpose, so the key that digests
// tokens never also authenticates the file.
func deriveKey(key []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

// mac authenticates one file's contents.
func (s *stateStore) mac(version int, generation uint64, tables []byte) []byte {
	mac := hmac.New(sha256.New, s.fileKey)
	var header [16]byte
	binary.BigEndian.PutUint64(header[:8], uint64(version)) //nolint:gosec // The file format version is a small positive constant.
	binary.BigEndian.PutUint64(header[8:], generation)
	mac.Write(header[:])
	mac.Write(tables)
	return mac.Sum(nil)
}

// tempSuffix and asideSuffix name the files the store keeps beside path: a
// write in progress, and the last file that could not be read.
const (
	tempSuffix  = ".tmp"
	asideSuffix = ".unreadable"
)

func (s *stateStore) report(err error) {
	if s.onError != nil {
		s.onError(err)
	}
}

// load reads the file. A missing file is the first start, or one after a
// failed write, and yields an empty state. A file readable beyond its owner is
// refused unread, the same rule the state directory around it is held to. A
// file whose MAC fails was written under another key or changed since, and is
// refused. A file older than the anchor's generation was left by a failed
// write or restored from before the newest one: its token tables are refused,
// which is reported, and its passkeys are returned alone.
func (s *stateStore) load() (stateFile, error) {
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return stateFile{}, nil
	}
	if err != nil {
		return stateFile{}, fmt.Errorf("auth: stat token file: %w", err)
	}
	if err := config.OwnerOnly("token file "+s.path, info, "the digest of every live token"); err != nil {
		return stateFile{}, fmt.Errorf("auth: %w", err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return stateFile{}, fmt.Errorf("auth: read token file: %w", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return stateFile{}, fmt.Errorf("auth: parse token file %s: %w", s.path, err)
	}
	if env.Version != stateFileVersion {
		return stateFile{}, fmt.Errorf("auth: token file %s is version %d, want %d", s.path, env.Version, stateFileVersion)
	}
	mac, err := base64.RawStdEncoding.DecodeString(env.MAC)
	if err != nil || !hmac.Equal(mac, s.mac(env.Version, env.Generation, env.Tables)) {
		return stateFile{}, fmt.Errorf("auth: token file %s fails its MAC, so it was changed or written under another key", s.path)
	}
	// A crash between writing the file and recording its generation leaves
	// the file one ahead of the anchor, and it is the newest file there is.
	anchored := s.anchor.Generation()
	switch {
	case env.Generation <= anchored:
	case env.Generation == anchored+1:
		if err := s.anchor.SetGeneration(env.Generation); err != nil {
			return stateFile{}, fmt.Errorf("auth: record token file generation: %w", err)
		}
	default:
		return stateFile{}, fmt.Errorf("auth: token file %s is generation %d, but the newest written is %d, so the two do not belong together", s.path, env.Generation, anchored)
	}
	var file stateFile
	if err := json.Unmarshal(env.Tables, &file); err != nil {
		return stateFile{}, fmt.Errorf("auth: parse token file %s: %w", s.path, err)
	}
	if env.Generation < anchored {
		s.report(fmt.Errorf("auth: token file %s is generation %d, but the newest written is %d, so it is an older copy: its tokens are refused and its passkeys kept", s.path, env.Generation, anchored))
		return stateFile{Passkeys: file.Passkeys}, nil
	}
	return file, nil
}

// moveAside renames a file load refused to path's aside name, so the next
// write does not destroy it and it stays readable by its owner alone.
func (s *stateStore) moveAside() {
	aside := s.path + asideSuffix
	if err := os.Rename(s.path, aside); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.report(fmt.Errorf("auth: move unreadable token file aside: %w", err))
		}
		return
	}
	if err := os.Chmod(aside, 0o600); err != nil {
		s.report(fmt.Errorf("auth: restrict %s: %w", aside, err))
	}
}

// sweep removes temporary files a crash left mid-write. They hold digests
// like the file itself and are never read back.
func (s *stateStore) sweep() {
	dir, prefix := filepath.Dir(s.path), filepath.Base(s.path)+tempSuffix
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.report(fmt.Errorf("auth: remove stale token file: %w", err))
		}
	}
}

// discard stops the token tables of whatever file a failed write left from
// being read again, by moving the anchor's generation one on. A file from
// before the write is then older than the anchor, and load takes only its
// passkeys. A file the write did leave, with only its generation unrecorded,
// becomes the current one. When the anchor cannot be moved either, nothing
// marks the file as old, and it is removed.
func (s *stateStore) discard() error {
	err := s.anchor.SetGeneration(s.anchor.Generation() + 1)
	if err == nil {
		return nil
	}
	if removeErr := os.Remove(s.path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return fmt.Errorf("auth: remove stale token file, so a restart restores revoked grants: %w", removeErr)
	}
	return fmt.Errorf("auth: token file removed, so a restart forgets every grant and passkey: %w", err)
}

// save replaces the file with state, one generation past the anchor's. The
// write goes to a temporary file in the same directory and is renamed over the
// old one, so a crash mid-write leaves the previous tables rather than a
// truncated file, and the directory is synced so the rename itself survives a
// crash. Only then is the generation recorded, so the anchor never names a
// file that does not exist. os.CreateTemp creates the file 0600.
func (s *stateStore) save(state stateFile) error {
	tables, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("auth: encode token file: %w", err)
	}
	generation := s.anchor.Generation() + 1
	raw, err := json.Marshal(envelope{
		Version:    stateFileVersion,
		Generation: generation,
		Tables:     tables,
		MAC:        base64.RawStdEncoding.EncodeToString(s.mac(stateFileVersion, generation, tables)),
	})
	if err != nil {
		return fmt.Errorf("auth: encode token file: %w", err)
	}
	createTemp := s.createTemp
	if createTemp == nil {
		createTemp = os.CreateTemp
	}
	dir := filepath.Dir(s.path)
	tmp, err := createTemp(dir, filepath.Base(s.path)+tempSuffix+"*")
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
	if err := syncDir(dir); err != nil {
		// The file is written: only its survival of a power loss is in doubt,
		// and removing it would not settle that either.
		s.report(fmt.Errorf("auth: sync token file directory: %w", err))
	}
	// Until the generation is recorded, the file before this one would still
	// load, so a failure here is a failed write.
	if err := s.anchor.SetGeneration(generation); err != nil {
		return fmt.Errorf("auth: record token file generation: %w", err)
	}
	return nil
}

// syncDir flushes dir's entries, making a rename in it durable. A file system
// that cannot sync a directory says so with EINVAL or ENOTSUP, and there is
// nothing more to do.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // dir is the operator-configured state_dir.
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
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
		Origin:     e.grant.Identity.Origin,
		ClientID:   e.grant.ClientID,
		Resource:   e.grant.Resource,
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
			Identity:    Identity{Subject: r.Subject, Email: r.Email, Claims: claims, Origin: r.Origin},
			ClientID:    r.ClientID,
			Resource:    r.Resource,
			family:      r.Grant,
			familyStart: r.GrantStart,
		},
		issued:  r.Issued,
		expires: r.Expires,
	}, nil
}
