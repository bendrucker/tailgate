package authserver

import (
	"net/url"
	"slices"
	"testing"

	"hegel.dev/go/hegel"
)

// A token request that names each parameter at most once is read as it was
// sent, less the parameters with no value. Repeating any one parameter the
// endpoint reads, with whatever value, refuses the request and names it.
func TestTokenParamsReadsEachParameterOnce(t *testing.T) {
	values := hegel.OneOf(hegel.Just(""), hegel.FromRegex(`[a-z:/.]{1,12}`, true))
	hegel.Test(t, func(ht *hegel.T) {
		form := url.Values{}
		for _, name := range append(slices.Clone(tokenParameters), "audience") {
			if hegel.Draw(ht, hegel.Booleans()) {
				form.Set(name, hegel.Draw(ht, values))
			}
		}

		params, repeated := tokenParams(form)
		if repeated != "" {
			ht.Fatalf("tokenParams(%v) says %s repeats", form, repeated)
		}
		for name := range form {
			if name != "audience" && params.Has(name) != (form.Get(name) != "") {
				ht.Fatalf("tokenParams(%v) = %v, wrong about whether %s was sent", form, params, name)
			}
			if params.Get(name) != form.Get(name) {
				ht.Fatalf("tokenParams(%v) = %v, which changes %s", form, params, name)
			}
		}

		twice := hegel.Draw(ht, hegel.SampledFrom(tokenParameters))
		form[twice] = []string{hegel.Draw(ht, values), hegel.Draw(ht, values)}
		if _, repeated := tokenParams(form); repeated != twice {
			ht.Fatalf("tokenParams(%v) names %q as repeated, want %s", form, repeated, twice)
		}
	})
}
