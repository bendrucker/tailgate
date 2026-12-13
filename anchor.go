package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/keychain"
)

const (
	// keychainService is the service attribute of the token key's item. It
	// matches the identifier releases are signed with.
	keychainService = "dev.bendrucker.tailgate"
	keychainLabel   = "tailgate token key"
	// anchorSize is the item's secret: the key, then the generation as eight
	// big-endian bytes.
	anchorSize = auth.AnchorKeySize + 8
)

// secretItem is one keychain item. keychain.Item implements it.
type secretItem interface {
	Read() ([]byte, error)
	Add(label string, secret []byte) error
	Update(secret []byte) error
}

// keychainItem names the token key's item. The account is the absolute
// state_dir, so two deployments on one machine never share a key.
func keychainItem(node config.Node) (keychain.Item, error) {
	dir, err := filepath.Abs(node.StateDir)
	if err != nil {
		return keychain.Item{}, err
	}
	return keychain.Item{Service: keychainService, Account: dir}, nil
}

// keychainAnchor is the token file's auth.Anchor, kept in one keychain item
// whose access list trusts tailgate's code signature alone. Reading the file
// gives nobody the key, and writing it cannot move the generation.
type keychainAnchor struct {
	item       secretItem
	key        []byte
	generation uint64
}

// openAnchor reads the item, creating it with a new key on the first start.
// Only a missing item is created: any other failure, such as a build the
// item's access list does not trust, leaves the item alone, since replacing a
// key the keychain merely refused to hand over would orphan every grant.
func openAnchor(item secretItem) (*keychainAnchor, error) {
	secret, err := item.Read()
	if errors.Is(err, keychain.ErrNotFound) {
		key := make([]byte, auth.AnchorKeySize)
		rand.Read(key)
		a := &keychainAnchor{item: item, key: key}
		if err := item.Add(keychainLabel, a.secret(0)); err != nil {
			return nil, err
		}
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if len(secret) != anchorSize {
		return nil, fmt.Errorf("the keychain item %s holds %d bytes, want %d", keychainService, len(secret), anchorSize)
	}
	return &keychainAnchor{
		item:       item,
		key:        secret[:auth.AnchorKeySize],
		generation: binary.BigEndian.Uint64(secret[auth.AnchorKeySize:]),
	}, nil
}

func (a *keychainAnchor) secret(generation uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), a.key...), generation)
}

func (a *keychainAnchor) Key() []byte { return a.key }

func (a *keychainAnchor) Generation() uint64 { return a.generation }

func (a *keychainAnchor) SetGeneration(generation uint64) error {
	if err := a.item.Update(a.secret(generation)); err != nil {
		return err
	}
	a.generation = generation
	return nil
}
