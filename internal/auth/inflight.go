package auth

import (
	"context"
	"errors"
	"sync"
)

// ErrGrantRevoked is the cause a held request's context ends with when the
// grant its token was issued under is revoked. A handler that sees its context
// done can tell that apart from the caller hanging up.
var ErrGrantRevoked = errors.New("auth: grant revoked")

// inflight is the set of requests each grant has admitted and not yet
// finished. Verifying a token once says nothing about the minutes or hours a
// stream it opened stays up, so a revocation ends them through here. It holds
// one entry per request in flight and nothing else, so what bounds requests
// bounds it.
type inflight struct {
	mu       sync.Mutex
	families map[string]map[*heldRequest]struct{}
}

type heldRequest struct {
	cancel context.CancelCauseFunc
}

// hold derives a context for a request admitted under family, which revoke
// cancels. release forgets the request and must be called when it ends. It is
// safe to call more than once.
func (f *inflight) hold(ctx context.Context, family string) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	held := &heldRequest{cancel: cancel}

	f.mu.Lock()
	if f.families == nil {
		f.families = make(map[string]map[*heldRequest]struct{})
	}
	requests := f.families[family]
	if requests == nil {
		requests = make(map[*heldRequest]struct{})
		f.families[family] = requests
	}
	requests[held] = struct{}{}
	f.mu.Unlock()

	return ctx, func() {
		f.mu.Lock()
		if requests := f.families[family]; requests != nil {
			delete(requests, held)
			if len(requests) == 0 {
				delete(f.families, family)
			}
		}
		f.mu.Unlock()
		cancel(nil)
	}
}

// revoke ends every request held under family. The requests are forgotten
// here, and each one's release then finds nothing left to remove.
func (f *inflight) revoke(family string) {
	f.mu.Lock()
	requests := f.families[family]
	delete(f.families, family)
	f.mu.Unlock()
	for held := range requests {
		held.cancel(ErrGrantRevoked)
	}
}

// held counts the requests in flight across every grant.
func (f *inflight) held() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, requests := range f.families {
		n += len(requests)
	}
	return n
}
