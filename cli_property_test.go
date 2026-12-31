package main

import (
	"slices"
	"testing"

	"github.com/alecthomas/kong"
	"hegel.dev/go/hegel"
)

// A command line spelled with two-dash flags, short flags, and positionals is
// never refused for its dashes, and the same line with one long flag spelled
// with a single dash ahead of any -- is.
func TestSingleDashRefusalMatchesSpelling(t *testing.T) {
	parser, err := kong.New(&cli{})
	if err != nil {
		t.Fatal(err)
	}
	root := parser.Model.Node
	long := []string{"config", "open-login", "replace", "help"}
	token := hegel.OneOf(
		hegel.Map(hegel.SampledFrom(long), func(name string) string { return "--" + name }),
		hegel.SampledFrom([]string{"-c", "-h", "-cpath", "--", "-", "serve", "enroll"}),
		hegel.FromRegex(`[a-z0-9@./]{1,12}`, true),
	)

	hegel.Test(t, func(ht *hegel.T) {
		args := hegel.Draw(ht, hegel.Lists(token).MaxSize(6))
		if err := refuseSingleDash(root, args); err != nil {
			ht.Fatalf("%q refused: %v", args, err)
		}

		bad := "-" + hegel.Draw(ht, hegel.SampledFrom(long))
		if hegel.Draw(ht, hegel.Booleans()) {
			bad += "=" + hegel.Draw(ht, hegel.FromRegex(`[a-z]{0,4}`, true))
		}
		end := slices.Index(args, "--")
		if end < 0 {
			end = len(args)
		}
		at := hegel.Draw(ht, hegel.Integers(0, end))
		withBad := slices.Insert(slices.Clone(args), at, bad)
		if err := refuseSingleDash(root, withBad); err == nil {
			ht.Fatalf("%q accepted", withBad)
		}
	})
}
