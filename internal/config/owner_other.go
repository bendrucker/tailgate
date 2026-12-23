//go:build !unix

package config

import "io/fs"

// foreignOwner reports nothing where a file's owner is not a uid.
func foreignOwner(fs.FileInfo) (uint32, bool) { return 0, false }

// replaceableOnlyByOwner checks nothing where a directory's mode bits do not
// say who can write to it.
func replaceableOnlyByOwner(string) error { return nil }
