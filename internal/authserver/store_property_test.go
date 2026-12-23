package authserver

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

// putWithin against a model that keeps each owner's handles oldest first:
// an owner at the cap loses exactly their oldest entry, nobody loses an entry
// to another owner, and the table refuses only when it is full.
func TestPutWithinEvictsOnlyTheOwnersOldest(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		limit := hegel.Draw(ht, hegel.Integers(1, 3))
		size := hegel.Draw(ht, hegel.Integers(1, 6))
		table := newTable[string](size, time.Minute, func() time.Time { return time.Unix(1_800_000_000, 0) })
		model := map[string][]string{}
		live := func() int {
			n := 0
			for _, handles := range model {
				n += len(handles)
			}
			return n
		}

		owners := hegel.SampledFrom([]string{"a", "b", "c"})
		for range hegel.Draw(ht, hegel.Integers(0, 24)) {
			owner := hegel.Draw(ht, owners)
			if held := model[owner]; len(held) > 0 && hegel.Draw(ht, hegel.Booleans()) {
				at := hegel.Draw(ht, hegel.Integers(0, len(held)-1))
				if got, ok := table.take(held[at]); !ok || got != owner {
					ht.Fatalf("take of %s's live entry = %q, %v", owner, got, ok)
				}
				model[owner] = slices.Delete(held, at, at+1)
				continue
			}

			if len(model[owner]) >= limit {
				model[owner] = model[owner][1:]
			}
			handle, ok := table.putWithin(owner, limit, func(other string) bool { return other == owner })
			if want := live() < size; ok != want {
				ht.Fatalf("putWithin for %s with %d of %d held = %v, want %v", owner, live(), size, ok, want)
			}
			if ok {
				model[owner] = append(model[owner], handle)
			}
			if got := table.len(); got != live() {
				ht.Fatalf("table holds %d entries, want %d", got, live())
			}
			for owner, handles := range model {
				for _, handle := range handles {
					if got, ok := table.peek(handle); !ok || got != owner {
						ht.Fatalf("%s's entry is gone after another put", owner)
					}
				}
			}
		}
	})
}

func TestNavigationRequiresEveryFetchMetadataHeaderToAgree(t *testing.T) {
	values := hegel.OneOf(
		hegel.SampledFrom([]string{"document", "navigate", "empty", "image", "iframe", "no-cors", "cors", "same-origin", "", "Document", "NAVIGATE", " navigate", "document, image"}),
		hegel.FromRegex(`[ -~]{0,12}`, true),
	)

	hegel.Test(t, func(ht *hegel.T) {
		h := http.Header{}
		want := true
		for name, expect := range map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"} {
			for _, value := range hegel.Draw(ht, hegel.Lists(values).MaxSize(2)) {
				h.Add(name, value)
				want = want && value == expect
			}
		}
		h.Set("Sec-Fetch-Site", hegel.Draw(ht, values))
		if got := navigation(h); got != want {
			ht.Fatalf("navigation(%v) = %v, want %v", h, got, want)
		}
	})
}
