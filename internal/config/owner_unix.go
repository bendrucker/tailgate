//go:build unix

package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// foreignOwner reports the uid that owns info when it is neither the uid
// tailgate runs as nor root. Root is accepted because it can already do
// anything the owner could.
func foreignOwner(info fs.FileInfo) (uint32, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	if stat.Uid == 0 || int(stat.Uid) == os.Geteuid() {
		return 0, false
	}
	return stat.Uid, true
}

// replaceableOnlyByOwner refuses a file whose directory lets anyone but
// tailgate's user or root write to it. Such a directory lets them rename the
// checked file away and put their own in its place between one load and the
// next. A symlinked path is judged by the directory its target is in, which
// is the one the open went through last.
func replaceableOnlyByOwner(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", path, err)
	}
	dir := filepath.Dir(resolved)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s is in %s, which is mode %#o, writable beyond its owner, so anyone who can write there can replace it", path, dir, perm)
	}
	if uid, foreign := foreignOwner(info); foreign {
		return fmt.Errorf("%s is in %s, which is owned by uid %d, neither tailgate's user nor root, who can replace it", path, dir, uid)
	}
	return nil
}
