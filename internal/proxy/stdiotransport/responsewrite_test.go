package stdiotransport

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// stalledPost sends one POST over a connection of its own and never reads the
// answer, which is a client that asks for a response and then stops taking it.
// The receive buffer is kept small so the server's write backs up after a few
// megabytes rather than after whatever the host's loopback absorbs.
func stalledPost(t *testing.T, h *harness, c call) {
	t.Helper()
	conn, err := net.Dial("tcp", h.gateway.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial the gateway: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.(*net.TCPConn).SetReadBuffer(4 << 10); err != nil {
		t.Fatalf("shrink the receive buffer: %v", err)
	}
	writeRawPost(t, conn, c)
}

func writeRawPost(t *testing.T, conn net.Conn, c call) {
	t.Helper()
	var request strings.Builder
	request.WriteString("POST / HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\n")
	fmt.Fprintf(&request, "%s: %s\r\n", subjectHeader, c.subject)
	if c.protocol != "" {
		fmt.Fprintf(&request, "%s: %s\r\n", protocolVersionHeader, c.protocol)
	}
	if c.session != "" {
		fmt.Fprintf(&request, "%s: %s\r\n", sessionHeader, c.session)
	}
	fmt.Fprintf(&request, "Content-Length: %d\r\n\r\n%s", len(c.body), c.body)
	if _, err := conn.Write([]byte(request.String())); err != nil {
		t.Fatalf("write the request: %v", err)
	}
}

// largeAnswers answers like the echo server, except that a tools/call gets a
// result no socket buffer absorbs: megabytes on the child's line, and several
// times that once the id is restored and the angle brackets are escaped.
func largeAnswers(c *scriptedChild, msg message) {
	if msg.Method == "tools/call" {
		c.result(msg, `"`+strings.Repeat("<", 3<<20)+`"`)
		return
	}
	echoServer(c, msg)
}

// floodUntil has the child emit large notifications until done reports true.
// Each is taken by the transport's reader before the next is offered, so the
// flood paces itself to the code under test.
func floodUntil(t *testing.T, child *scriptedChild, what string, done func() bool) {
	t.Helper()
	payload := strings.Repeat("A", 256<<10)
	deadline := time.Now().Add(testDeadline)
	for seq := 0; !done(); seq++ {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		child.notify(seq, payload)
	}
}

// overflowedStreams counts the subscription streams closed for falling behind
// whose handlers have yet to return.
func (t *Transport) overflowedStreams() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for _, s := range t.sessions {
		s.mu.Lock()
		for l := range s.listeners {
			if l.overflowed {
				count++
			}
		}
		s.mu.Unlock()
	}
	return count
}

// TestStalledJSONReaderIsCutAtTheWriteDeadline covers the caller that asks for
// a large answer and never reads it. The server sets no write timeout, so the
// handler would sit in Write for as long as the client held the connection,
// with the session claimed and off the idle sweep the whole time.
func TestStalledJSONReaderIsCutAtTheWriteDeadline(t *testing.T) {
	h := newScriptedHarness(t, Options{
		RequestTimeout: 500 * time.Millisecond,
		IdleTimeout:    200 * time.Millisecond,
	}, largeAnswers)

	stalledPost(t, h, call{subject: "mallory", protocol: stateless, body: statelessBody(1, "tools/call", "")})
	h.children.next(t)

	waitFor(t, "the idle sweep to take the child its caller stopped reading from", func() bool {
		return h.transport.sessionCount() == 0 && h.transport.reservedSlots("mallory") == 0
	})
}

// TestStalledStreamReaderIsCutAtTheWriteDeadline is the same caller on the one
// response held open. A stream is exempt from the exchange timeout as a whole,
// but an event that cannot be delivered still ends it.
func TestStalledStreamReaderIsCutAtTheWriteDeadline(t *testing.T) {
	held := holdingSubscriptions()
	h := newScriptedHarness(t, Options{
		RequestTimeout:    500 * time.Millisecond,
		IdleTimeout:       200 * time.Millisecond,
		KeepAliveInterval: time.Hour,
	}, held.answer)

	stalledPost(t, h, call{subject: "mallory", protocol: stateless, body: statelessBody(1, listenMethod, "")})
	child := h.children.next(t)
	held.next(t)

	floodUntil(t, child, "the stalled stream's handler to return", func() bool {
		return h.transport.listenerCount() == 0
	})
	waitFor(t, "the idle sweep to take the child its caller stopped reading from", func() bool {
		return h.transport.sessionCount() == 0 && h.transport.reservedSlots("mallory") == 0
	})
}

// TestStalledStreamsHoldTheirSlots covers the cap against the same caller. A
// stream that falls behind is closed to the child at once, but its handler is
// still parked on the client, so a slot freed at that moment would let one
// caller stack handlers without limit by never reading any of them. Close must
// not wait on those handlers either: a retired router closes its transports on
// reload, and a caller holding a connection open would hold the reload.
func TestStalledStreamsHoldTheirSlots(t *testing.T) {
	const capacity = 2
	held := holdingSubscriptions()
	h := newScriptedHarness(t, Options{
		MaxSessions:       capacity,
		IdleTimeout:       time.Hour,
		KeepAliveInterval: time.Hour,
	}, held.answer)

	for id := range capacity {
		stalledPost(t, h, call{subject: "mallory", protocol: stateless, body: statelessBody(id+1, listenMethod, "")})
		held.next(t)
	}
	child := h.children.next(t)
	floodUntil(t, child, "every stalled stream to fall behind", func() bool {
		return h.transport.overflowedStreams() == capacity
	})

	response := h.do(t, call{subject: "mallory", protocol: stateless, body: statelessBody(capacity+1, listenMethod, "")})
	response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests {
		t.Errorf("expected a stream past the cap to be refused while the stalled handlers live, got %d", response.StatusCode)
	}

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		if err := h.transport.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	awaitClose(t, closed, "Close to abandon the handlers parked in a write")
}

// TestCloseAbandonsAStalledJSONWrite is the reload hazard on an ordinary
// response, where nothing but the caller's connection holds the handler.
func TestCloseAbandonsAStalledJSONWrite(t *testing.T) {
	h := newScriptedHarness(t, Options{IdleTimeout: time.Hour}, largeAnswers)
	id := h.initialize(t, "mallory")

	child := h.children.next(t)

	stalledPost(t, h, call{subject: "mallory", session: id, body: requestBody(2, "tools/call", "")})
	// Once the answer has left the correlation map, the handler is past the
	// child and into the write.
	waitFor(t, "the request to reach the child", func() bool {
		return len(child.messagesSent()) == 2
	})
	waitFor(t, "the child's answer to reach the handler", func() bool {
		return h.transport.pendingRequests() == 0
	})

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		if err := h.transport.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	awaitClose(t, closed, "Close to abandon the handler parked in a write")
}

// TestWriteDeadlineEndsWithItsResponse covers the connection a response leaves
// behind. The deadline is set on the connection, which carries the client's
// next request too, so one left standing would cut an answer that arrives
// after it for no fault of the client's.
func TestWriteDeadlineEndsWithItsResponse(t *testing.T) {
	const timeout = 200 * time.Millisecond
	h := newHarness(t, Options{RequestTimeout: timeout})
	id := h.initialize(t, "alice")

	conn, err := net.Dial("tcp", h.gateway.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial the gateway: %v", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	for attempt := range 2 {
		if attempt > 0 {
			time.Sleep(2 * timeout)
		}
		writeRawPost(t, conn, call{subject: "alice", session: id, body: requestBody(attempt, "tools/list", "kept")})
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("request %d on the connection: %v", attempt, err)
		}
		answer := decodeMessage(t, response)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || answer["result"] == nil {
			t.Fatalf("request %d on the connection: status %d, answer %v", attempt, response.StatusCode, answer)
		}
	}
}
