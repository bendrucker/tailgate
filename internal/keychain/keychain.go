// Package keychain keeps small secrets in the macOS keychain, readable only by
// the binary that created them.
//
// An item is created in the default keychain, the login keychain for a
// LaunchAgent and the System keychain for a LaunchDaemon, with an access
// control list trusting the calling binary alone, by its code signature's
// designated requirement. macOS also binds the item to a partition: the
// signer's team for a Developer ID signature, which every release shares, and
// otherwise the build's own cdhash, which the next build, however it is
// signed, fails. Every call disables user interaction. An
// untrusted binary gets an error instead of a prompt that would block a
// launchd job.
package keychain

import "errors"

var (
	// ErrNotFound means no item exists for the service and account.
	ErrNotFound = errors.New("keychain: item not found")
	// ErrUnsupported means this build has no keychain support: it is not darwin,
	// or it was built without cgo.
	ErrUnsupported = errors.New("keychain: unsupported on this build, which needs darwin and cgo")
)

// Item names one generic password by its service and account attributes.
type Item struct {
	Service string
	Account string
}
