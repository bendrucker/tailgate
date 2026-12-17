//go:build !darwin || !cgo

package keychain

// Read reports [ErrUnsupported] without a keychain.
func (Item) Read() ([]byte, error) { return nil, ErrUnsupported }

// Add reports [ErrUnsupported] without a keychain.
func (Item) Add(string, []byte) error { return ErrUnsupported }

// Update reports [ErrUnsupported] without a keychain.
func (Item) Update([]byte) error { return ErrUnsupported }

// Delete reports [ErrUnsupported] without a keychain.
func (Item) Delete() error { return ErrUnsupported }
