package stdiotransport

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// liveChildren reports the cap slots held across every identity, which is what
// a slot leaked on any exit path shows up in.
func (t *Transport) liveChildren() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.children
}

// TestUpstreamCapHoldsAcrossIdentities covers the bound the per-identity cap
// cannot give. Each caller is held to its own few children, but the callers
// are as many as policy admits, and the host pays for every child. Initializes
// are held until every attempt has been decided, so each child at the cap is
// busy and the count is of concurrent processes rather than of turns taken.
func TestUpstreamCapHoldsAcrossIdentities(t *testing.T) {
	const (
		capacity   = 3
		identities = 8
		each       = 2
		attempts   = identities * each
	)
	gate := make(chan struct{})
	h := newScriptedHarness(t, Options{MaxSessions: each, MaxTotalChildren: capacity}, func(c *scriptedChild, msg message) {
		if msg.Method == initializeMethod {
			<-gate
		}
		echoServer(c, msg)
	})
	statuses := make([]int, attempts)
	refusals := make(chan struct{}, attempts)
	var wait sync.WaitGroup
	for i := range attempts {
		wait.Go(func() {
			response := h.do(t, call{subject: fmt.Sprintf("identity-%d", i%identities), body: initializeBody})
			defer response.Body.Close()
			statuses[i] = response.StatusCode
			if response.StatusCode == http.StatusTooManyRequests {
				refusals <- struct{}{}
			}
		})
	}
	for range attempts - capacity {
		select {
		case <-refusals:
		case <-time.After(testDeadline):
			t.Fatal("timed out waiting for the refusals")
		}
	}
	if live := h.transport.liveChildren(); live != capacity {
		t.Errorf("expected %d children at the cap, got %d", capacity, live)
	}
	if started := h.children.startedCount(); started != capacity {
		t.Errorf("expected %d children spawned, got %d", capacity, started)
	}
	close(gate)
	wait.Wait()

	counts := map[int]int{}
	for _, status := range statuses {
		counts[status]++
	}
	want := map[int]int{http.StatusOK: capacity, http.StatusTooManyRequests: attempts - capacity}
	if diff := cmp.Diff(want, counts); diff != "" {
		t.Errorf("statuses across %d identities (-want +got):\n%s", identities, diff)
	}

	denials := 0
	for _, decision := range h.audit.decisions() {
		if decision.Reason == ReasonUpstreamCap {
			denials++
		}
	}
	if denials != attempts-capacity {
		t.Errorf("expected %d refusals audited against the upstream's cap, got %d", attempts-capacity, denials)
	}
}

// TestUpstreamCapSlotFollowsTheChild covers every way a slot comes back. It
// stands for a live process, so it is taken before the spawn and given up only
// once the child is gone, however the child came to go.
func TestUpstreamCapSlotFollowsTheChild(t *testing.T) {
	expectStatus := func(t *testing.T, h *harness, c call, want int) {
		t.Helper()
		response := h.do(t, c)
		t.Cleanup(func() { response.Body.Close() })
		if response.StatusCode != want {
			t.Fatalf("expected %d, got %d", want, response.StatusCode)
		}
	}
	awaitFree := func(t *testing.T, h *harness) {
		t.Helper()
		waitFor(t, "the upstream's slot to come back", func() bool { return h.transport.liveChildren() == 0 })
	}

	t.Run("the idle sweep reaps the child", func(t *testing.T) {
		h := newHarness(t, Options{MaxSessions: 1, MaxTotalChildren: 1, IdleTimeout: 100 * time.Millisecond})
		h.initialize(t, "alice")
		awaitFree(t, h)
		expectStatus(t, h, call{subject: "bob", body: initializeBody}, http.StatusOK)
	})

	t.Run("the client deletes its session", func(t *testing.T) {
		h := newHarness(t, Options{MaxSessions: 1, MaxTotalChildren: 1, IdleTimeout: time.Hour})
		session := h.initialize(t, "alice")
		expectStatus(t, h, call{subject: "bob", body: initializeBody}, http.StatusTooManyRequests)

		expectStatus(t, h, call{method: http.MethodDelete, subject: "alice", session: session}, http.StatusNoContent)
		awaitFree(t, h)
		expectStatus(t, h, call{subject: "bob", body: initializeBody}, http.StatusOK)
	})

	t.Run("the child exits on its own", func(t *testing.T) {
		h := newHarness(t, Options{MaxSessions: 1, MaxTotalChildren: 1, IdleTimeout: time.Hour})
		h.initialize(t, "alice")
		h.children.next(t).Kill()
		awaitFree(t, h)
		expectStatus(t, h, call{subject: "bob", protocol: stateless, body: statelessBody(1, "tools/list", "")}, http.StatusOK)
	})

	t.Run("the child never starts", func(t *testing.T) {
		h := newHarness(t, Options{MaxSessions: 1, MaxTotalChildren: 1})
		h.children.startErr = errors.New("exec: no such file")
		expectStatus(t, h, call{subject: "alice", body: initializeBody}, http.StatusBadGateway)
		if live := h.transport.liveChildren(); live != 0 {
			t.Errorf("a child that never started holds %d slots", live)
		}
	})

	t.Run("the child refuses the handshake", func(t *testing.T) {
		h := newScriptedHarness(t, Options{MaxSessions: 1, MaxTotalChildren: 1}, func(c *scriptedChild, msg message) {
			if msg.IsRequest() {
				c.failure(msg, codeMethodNotFound, "no such method")
			}
		})
		expectStatus(t, h, call{subject: "alice", protocol: stateless, body: statelessBody(1, "tools/list", "")}, http.StatusBadGateway)
		awaitFree(t, h)
	})

	t.Run("the transport closes", func(t *testing.T) {
		h := newHarness(t, Options{MaxTotalChildren: 2, IdleTimeout: time.Hour})
		h.initialize(t, "alice")
		h.initialize(t, "bob")
		if err := h.transport.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		awaitFree(t, h)
	})
}

// TestUpstreamCapNeverEvictsAnotherIdentity covers who pays at the upstream's
// cap. A caller with an idle child of its own gives that one up for the new
// one, as it does at its own cap. A caller with none is refused rather than
// handed a slot taken from someone else, whose session would end under them
// for a stranger's request.
func TestUpstreamCapNeverEvictsAnotherIdentity(t *testing.T) {
	h := newHarness(t, Options{MaxSessions: 2, MaxTotalChildren: 2, IdleTimeout: time.Hour})
	first := h.initialize(t, "alice")
	bystander := h.initialize(t, "bob")

	refused := h.do(t, call{subject: "carol", body: initializeBody})
	defer refused.Body.Close()
	if refused.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for an identity with nothing of its own to evict, got %d", refused.StatusCode)
	}
	if refusal, _ := decodeMessage(t, refused)["error"].(map[string]any); refusal["message"] != upstreamCapMessage {
		t.Errorf("the refusal said %v, want %q", refusal, upstreamCapMessage)
	}
	// The refusal cost the sessions holding the slots nothing.
	h.session(t, first)
	h.session(t, bystander)

	second := h.initialize(t, "alice")
	if second == first {
		t.Fatal("expected a fresh session")
	}
	after := h.do(t, call{subject: "alice", session: first, body: requestBody(2, "tools/list", "")})
	after.Body.Close()
	if after.StatusCode != http.StatusNotFound {
		t.Errorf("expected the caller's own idle session to be the one evicted, got %d", after.StatusCode)
	}
	h.session(t, bystander)
	if live := h.transport.liveChildren(); live != 2 {
		t.Errorf("expected the upstream to stay at its cap of 2, got %d", live)
	}
}

// TestUpstreamCapIsNeverBelowOneCallersOwn covers a misconfiguration the
// config refuses and a zero value it never sees. A total below the
// per-identity cap would make the smaller number the real limit on each caller
// while the larger one is what the operator reads.
func TestUpstreamCapIsNeverBelowOneCallersOwn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options Options
		want    int
	}{
		{name: "unset", options: Options{}, want: DefaultMaxTotalChildren},
		{name: "set", options: Options{MaxSessions: 2, MaxTotalChildren: 8}, want: 8},
		{name: "below the per-identity cap", options: Options{MaxSessions: 6, MaxTotalChildren: 2}, want: 6},
		{name: "a per-identity cap above the default total", options: Options{MaxSessions: DefaultMaxTotalChildren + 1}, want: DefaultMaxTotalChildren + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.options.withDefaults().MaxTotalChildren; got != tc.want {
				t.Errorf("MaxTotalChildren = %d, want %d", got, tc.want)
			}
		})
	}
}
