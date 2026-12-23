//go:build unix

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadRefusesConfigReadableBeyondItsOwner covers the mode boundary on the
// file holding every upstream's API keys. The documented location is a system
// path, and a file created there without thought is world-readable.
func TestLoadRefusesConfigReadableBeyondItsOwner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{name: "owner read write", mode: 0o600},
		{name: "owner read only", mode: 0o400},
		{name: "owner all", mode: 0o700},
		{name: "group readable", mode: 0o640, wantErr: true},
		{name: "group writable", mode: 0o620, wantErr: true},
		{name: "other readable", mode: 0o604, wantErr: true},
		{name: "world readable", mode: 0o644, wantErr: true},
		{name: "world writable", mode: 0o666, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := ownerOnlyCopy(t, "testdata/tailgate.hujson")
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			_, err := Load(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// otherUID is a uid that is neither root nor the test's own. Giving a file to
// it takes root, so the tests that need one skip without it.
func otherUID(t *testing.T) int {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("chown to another user needs root")
	}
	return 65534
}

// TestLoadRefusesConfigOwnedByAnotherUser covers the case the mode cannot: a
// 0600 file is private to its owner, and when that owner is not tailgate, the
// owner decides what tailgate runs.
func TestLoadRefusesConfigOwnedByAnotherUser(t *testing.T) {
	path := ownerOnlyCopy(t, "testdata/tailgate.hujson")
	if _, err := Load(path); err != nil {
		t.Fatalf("Load of its own file: %v", err)
	}
	uid := otherUID(t)
	if err := os.Chown(path, uid, -1); err != nil {
		t.Fatalf("chown: %v", err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("Load accepted a config another user owns")
	}
	if !strings.Contains(err.Error(), "owned by uid 65534") {
		t.Errorf("error = %q, want it to name the owner", err)
	}
}

// TestLoadRefusesConfigInADirectoryOthersCanWrite covers the file's name
// rather than the file: a directory someone else can write lets them swap the
// checked file for their own.
func TestLoadRefusesConfigInADirectoryOthersCanWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{name: "owner only", mode: 0o700},
		{name: "world readable", mode: 0o755},
		{name: "group writable", mode: 0o775, wantErr: true},
		{name: "world writable", mode: 0o757, wantErr: true},
		{name: "world writable and sticky", mode: 0o777 | os.ModeSticky, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := ownerOnlyCopy(t, "testdata/tailgate.hujson")
			dir := filepath.Dir(path)
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			_, err := Load(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Load error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(err.Error(), dir) {
				t.Errorf("error = %q, want it to name the directory", err)
			}

			// A link elsewhere does not launder the directory: the one the
			// file is really in is the one judged.
			link := filepath.Join(t.TempDir(), "link.hujson")
			if err := os.Symlink(path, link); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			if _, err := Load(link); (err != nil) != tc.wantErr {
				t.Fatalf("Load through a link error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadRefusesConfigInAnotherUsersDirectory(t *testing.T) {
	path := ownerOnlyCopy(t, "testdata/tailgate.hujson")
	uid := otherUID(t)
	if err := os.Chown(filepath.Dir(path), uid, -1); err != nil {
		t.Fatalf("chown: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted a config in a directory another user owns")
	}
}
