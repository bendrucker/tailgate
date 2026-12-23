//go:build unix

package config

import (
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

// statInfo is a file as stat reports it, with a mode and owner of the test's
// choosing.
type statInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (statInfo) Name() string        { return "state" }
func (statInfo) Size() int64         { return 0 }
func (i statInfo) Mode() fs.FileMode { return i.mode }
func (statInfo) ModTime() time.Time  { return time.Time{} }
func (i statInfo) IsDir() bool       { return i.mode.IsDir() }
func (i statInfo) Sys() any          { return &syscall.Stat_t{Uid: i.uid} }

// TestOwnerOnlyAcceptsExactlyPrivateStateOfItsOwn holds OwnerOnly to the rule
// spelled out bit by bit: no permission for group or other, and an owner that
// is tailgate's user or root. File type and the set-id and sticky bits do not
// enter into it.
func TestOwnerOnlyAcceptsExactlyPrivateStateOfItsOwn(t *testing.T) {
	self := uint32(os.Geteuid())
	hegel.Test(t, func(ht *hegel.T) {
		perm := fs.FileMode(hegel.Draw(ht, hegel.Integers(0, 0o777)))
		kind := hegel.Draw(ht, hegel.SampledFrom([]fs.FileMode{0, fs.ModeDir, fs.ModeSetuid, fs.ModeSetgid, fs.ModeSticky, fs.ModeDir | fs.ModeSticky}))
		uid := hegel.Draw(ht, hegel.OneOf(
			hegel.SampledFrom([]uint32{0, self, self + 1, 65534}),
			hegel.Integers[uint32](0, 1<<32-1),
		))

		private := true
		for bit := range 6 {
			if perm&(1<<bit) != 0 {
				private = false
			}
		}
		want := private && (uid == 0 || uid == self)

		err := OwnerOnly("state", statInfo{mode: perm | kind, uid: uid}, "a secret")
		if (err == nil) != want {
			ht.Fatalf("OwnerOnly(mode %v, uid %d) = %v, want accepted = %v", perm|kind, uid, err, want)
		}
	})
}
