package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/keychain"
)

// fakeItem is a keychain item in memory.
type fakeItem struct {
	secret []byte
	err    error
	adds   int
}

func (f *fakeItem) Read() ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.secret == nil {
		return nil, keychain.ErrNotFound
	}
	return bytes.Clone(f.secret), nil
}

func (f *fakeItem) Add(_ string, secret []byte) error {
	if f.secret != nil {
		return errors.New("duplicate item")
	}
	f.adds++
	f.secret = bytes.Clone(secret)
	return nil
}

func (f *fakeItem) Update(secret []byte) error {
	if f.secret == nil {
		return keychain.ErrNotFound
	}
	f.secret = bytes.Clone(secret)
	return nil
}

// The first start creates the item, and later starts read back the same key
// and the newest generation.
func TestAnchorKeepsKeyAndGeneration(t *testing.T) {
	item := &fakeItem{}
	first, err := openAnchor(item)
	if err != nil {
		t.Fatalf("openAnchor: %v", err)
	}
	if len(first.Key()) != auth.AnchorKeySize || first.Generation() != 0 {
		t.Fatalf("new anchor: key %d bytes, generation %d", len(first.Key()), first.Generation())
	}
	if err := first.SetGeneration(41); err != nil {
		t.Fatalf("SetGeneration: %v", err)
	}

	second, err := openAnchor(item)
	if err != nil {
		t.Fatalf("openAnchor again: %v", err)
	}
	if !bytes.Equal(second.Key(), first.Key()) || second.Generation() != 41 {
		t.Errorf("reopened anchor: same key %t, generation %d, want 41", bytes.Equal(second.Key(), first.Key()), second.Generation())
	}
	if item.adds != 1 {
		t.Errorf("item added %d times, want once", item.adds)
	}
}

// A keychain that refuses the read is never answered with a new key, which
// would orphan every grant the old one keyed.
func TestAnchorLeavesARefusedItemAlone(t *testing.T) {
	item := &fakeItem{err: errors.New("keychain: read: user interaction is not allowed")}
	if _, err := openAnchor(item); err == nil {
		t.Fatal("openAnchor succeeded on a refused read")
	}
	if item.adds != 0 {
		t.Errorf("item added %d times after a refused read, want none", item.adds)
	}
}

func TestAnchorRefusesMalformedItem(t *testing.T) {
	if _, err := openAnchor(&fakeItem{secret: make([]byte, 32)}); err == nil {
		t.Error("openAnchor accepted an item without a generation")
	}
}
