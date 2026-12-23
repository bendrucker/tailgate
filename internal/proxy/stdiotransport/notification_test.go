package stdiotransport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// cancellation is a notifications/cancelled as the child received it.
type cancellation struct {
	RequestID string
	Reason    string
}

// cancellationsSent reads back every cancellation that reached the child, with
// the id each names in the form the child was sent it.
func cancellationsSent(t *testing.T, child *scriptedChild) []cancellation {
	t.Helper()
	var sent []cancellation
	for _, msg := range child.messagesSent() {
		if msg.Method != cancelledMethod {
			continue
		}
		var envelope struct {
			Params struct {
				RequestID json.RawMessage `json:"requestId"`
				Reason    string          `json:"reason"`
			} `json:"params"`
		}
		if err := json.Unmarshal(msg.Line, &envelope); err != nil {
			t.Fatalf("decode the cancellation the child was sent: %v", err)
		}
		sent = append(sent, cancellation{RequestID: string(envelope.Params.RequestID), Reason: envelope.Params.Reason})
	}
	return sent
}

func cancelBody(requestID string, reason string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"requestId":%s,"reason":%q}}`, cancelledMethod, requestID, reason)
}

// expectAccepted posts a one-way message and requires the 202 every one of
// them gets, whether or not it went any further.
func expectAccepted(t *testing.T, h *harness, c call) {
	t.Helper()
	response := h.do(t, c)
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", response.StatusCode)
	}
}

// holdRequest posts a tools/call the child never answers and returns it as the
// child received it, with the func that has its caller hang up.
func holdRequest(t *testing.T, h *harness, held *heldRequests, c call) (message, func()) {
	t.Helper()
	ctx, hangUp := context.WithCancel(t.Context())
	c.ctx = ctx
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		if response := h.do(t, c); response != nil {
			response.Body.Close()
		}
	}()
	t.Cleanup(func() {
		hangUp()
		<-returned
	})
	return held.next(t), func() {
		hangUp()
		awaitClose(t, returned, "the abandoned request to return")
	}
}

// TestCancellationNamesTheMintedID covers the one notification that names a
// request. The caller knows it by an id that never reached the child, so the
// cancellation is carried under the id that did, with everything else it said
// intact. Having told the child once, the caller's hangup that follows does
// not tell it again.
func TestCancellationNamesTheMintedID(t *testing.T) {
	held := holding("tools/call")
	h := newScriptedHarness(t, Options{}, held.answer)
	session := h.initialize(t, "alice")
	child := h.children.next(t)

	carried, hangUp := holdRequest(t, h, held, call{subject: "alice", session: session, body: requestBody(7, "tools/call", "held")})
	// A second request in flight, which the cancellation does not name.
	holdRequest(t, h, held, call{subject: "alice", session: session, body: requestBody(8, "tools/call", "kept")})

	expectAccepted(t, h, call{subject: "alice", session: session, body: cancelBody("7", "user asked")})

	want := []cancellation{{RequestID: string(carried.ID), Reason: "user asked"}}
	if diff := cmp.Diff(want, cancellationsSent(t, child)); diff != "" {
		t.Fatalf("cancellations the child was sent (-want +got):\n%s", diff)
	}

	hangUp()
	waitFor(t, "the abandoned request to leave the correlation map", func() bool {
		return h.transport.pendingRequests() == 1
	})
	if diff := cmp.Diff(want, cancellationsSent(t, child)); diff != "" {
		t.Errorf("cancellations after the caller also hung up (-want +got):\n%s", diff)
	}
}

// TestCancellationOfNothingTheCallerHoldsIsDropped covers what a cancellation
// may not reach. Minted ids pass through the child, and on a child that an
// identity's clients share, one that could name them could cancel a request
// belonging to another. The lookup runs over the ids callers wrote, so a
// minted id names nothing, and neither does an id no request is in flight
// under.
func TestCancellationOfNothingTheCallerHoldsIsDropped(t *testing.T) {
	held := holding("tools/call")
	h := newScriptedHarness(t, Options{}, held.answer)
	carried, _ := holdRequest(t, h, held, call{subject: "alice", protocol: stateless, body: statelessBody(7, "tools/call", "")})
	child := h.children.next(t)

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "the minted id itself", body: cancelBody(string(carried.ID), "guessed")},
		{name: "an id nothing is in flight under", body: cancelBody("99", "stale")},
		{name: "the same digits as a string", body: cancelBody(`"7"`, "wrong type")},
		{name: "an id that is no JSON-RPC id", body: cancelBody(`{"id":7}`, "structured")},
		{name: "no id", body: fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":{"reason":"nothing named"}}`, cancelledMethod)},
		{name: "no params", body: fmt.Sprintf(`{"jsonrpc":"2.0","method":%q}`, cancelledMethod)},
		{name: "params that are no object", body: fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"params":[7]}`, cancelledMethod)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectAccepted(t, h, call{subject: "alice", protocol: stateless, body: tc.body})
			if sent := cancellationsSent(t, child); len(sent) != 0 {
				t.Errorf("the child was sent %v", sent)
			}
		})
	}

	// Another identity has a child of its own, so its cancellation of the same
	// id never reaches this one.
	expectAccepted(t, h, call{subject: "bob", protocol: stateless, body: cancelBody("7", "not mine")})
	if sent := cancellationsSent(t, child); len(sent) != 0 {
		t.Errorf("another identity's cancellation reached the child: %v", sent)
	}
}

// TestAbandonedRequestIsCancelledAtTheChild covers the work nobody is waiting
// for. A child told nothing runs an abandoned tool call to completion, and a
// caller that retries on a timeout stacks one such call per attempt.
func TestAbandonedRequestIsCancelledAtTheChild(t *testing.T) {
	t.Run("the caller hung up", func(t *testing.T) {
		held := holding("tools/call")
		h := newScriptedHarness(t, Options{}, held.answer)
		session := h.initialize(t, "alice")
		child := h.children.next(t)

		carried, hangUp := holdRequest(t, h, held, call{subject: "alice", session: session, body: requestBody(1, "tools/call", "abandoned")})
		hangUp()

		want := []cancellation{{RequestID: string(carried.ID), Reason: reasonAbandoned}}
		waitFor(t, "the child to be told", func() bool { return len(cancellationsSent(t, child)) > 0 })
		if diff := cmp.Diff(want, cancellationsSent(t, child)); diff != "" {
			t.Errorf("cancellations the child was sent (-want +got):\n%s", diff)
		}
	})

	t.Run("the wait ran out", func(t *testing.T) {
		held := holding("tools/call")
		h := newScriptedHarness(t, Options{RequestTimeout: 50 * time.Millisecond}, held.answer)
		session := h.initialize(t, "alice")
		child := h.children.next(t)

		response := h.do(t, call{subject: "alice", session: session, body: requestBody(1, "tools/call", "slow")})
		response.Body.Close()
		if response.StatusCode != http.StatusGatewayTimeout {
			t.Fatalf("expected 504, got %d", response.StatusCode)
		}

		want := []cancellation{{RequestID: string(held.next(t).ID), Reason: reasonTimedOut}}
		if diff := cmp.Diff(want, cancellationsSent(t, child)); diff != "" {
			t.Errorf("cancellations the child was sent (-want +got):\n%s", diff)
		}
	})

	t.Run("the client closed its subscription", func(t *testing.T) {
		held := holdingSubscriptions()
		h := newScriptedHarness(t, Options{}, held.answer)

		ctx, hangUp := context.WithCancel(t.Context())
		defer hangUp()
		response := h.do(t, call{ctx: ctx, subject: "alice", protocol: stateless, body: statelessBody(1, listenMethod, "")})
		defer response.Body.Close()
		child := h.children.next(t)
		carried := held.next(t)

		hangUp()
		want := []cancellation{{RequestID: string(carried.ID), Reason: reasonAbandoned}}
		waitFor(t, "the child to be told", func() bool { return len(cancellationsSent(t, child)) > 0 })
		if diff := cmp.Diff(want, cancellationsSent(t, child)); diff != "" {
			t.Errorf("cancellations the child was sent (-want +got):\n%s", diff)
		}
	})

	t.Run("the child ended the subscription itself", func(t *testing.T) {
		held := holdingSubscriptions()
		h := newScriptedHarness(t, Options{}, held.answer)

		response := h.do(t, call{subject: "alice", protocol: stateless, body: statelessBody(1, listenMethod, "")})
		defer response.Body.Close()
		child := h.children.next(t)
		child.result(held.next(t), `{}`)
		if _, err := io.ReadAll(response.Body); err != nil {
			t.Fatalf("read the ended stream: %v", err)
		}

		waitFor(t, "the stream's handler to return", func() bool { return h.transport.listenerCount() == 0 })
		if sent := cancellationsSent(t, child); len(sent) != 0 {
			t.Errorf("the child was told to stop what it had already finished: %v", sent)
		}
	})
}

// TestForwardedNotificationIsEscaped covers the framing of the one caller
// message that is not rewritten for its id. U+2028 and U+2029 are legal raw
// inside a JSON string and are line breaks to readers that split on more than
// LF, so what follows one would stand as a frame of its own on the child's
// input. A request is re-encoded with both escaped, and a notification must
// reach the child the same way.
func TestForwardedNotificationIsEscaped(t *testing.T) {
	h := newHarness(t, Options{})
	session := h.initialize(t, "alice")
	child := h.children.next(t)

	const smuggled = `{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}`
	body := "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"message\":\"first\u2028" + smuggled + "\u2029\"}}"
	expectAccepted(t, h, call{subject: "alice", session: session, body: body})

	sent := child.messagesSent()
	forwarded := sent[len(sent)-1]
	if forwarded.Method != "notifications/progress" {
		t.Fatalf("the child's last message was %s", forwarded.Line)
	}
	if bytes.ContainsAny(forwarded.Line, "\u2028\u2029\r\n") {
		t.Errorf("a raw line break reached the child: %q", forwarded.Line)
	}
	var envelope struct {
		Params struct {
			Message string `json:"message"`
		} `json:"params"`
	}
	if err := json.Unmarshal(forwarded.Line, &envelope); err != nil {
		t.Fatalf("decode what the child was sent: %v", err)
	}
	if want := "first\u2028" + `{"jsonrpc":"2.0","id":1,"method":"tools/call"}` + "\u2029"; envelope.Params.Message != want {
		t.Errorf("the notification's content changed: %q, want %q", envelope.Params.Message, want)
	}
}
