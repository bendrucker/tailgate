package stdiotransport

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/bendrucker/tailgate/internal/proxy"
)

// errClientGone reports a response its client is no longer taking: the write
// failed, ran out its deadline, or the request was abandoned first.
var errClientGone = errors.New("stdiotransport: client stopped reading the response")

// boundedResponse puts a deadline on each write of one response.
//
// The server sets no write timeout, since an MCP response may be a stream
// with no end, so a client that stops reading would otherwise park the handler
// in Write for as long as it holds the connection open. A parked handler keeps
// its session off the idle sweep and its request in the drain, which is the
// caller's cap slot and Close held by someone who has gone.
//
// The deadline is renewed per write rather than set once, so a stream that is
// being read lasts as long as its subscription does. A ResponseWriter that
// cannot carry a write deadline (a recorder) leaves the write as it found it.
type boundedResponse struct {
	w       http.ResponseWriter
	control *http.ResponseController
	timeout time.Duration

	// mu orders a write's own deadline against the watcher's, so a deadline
	// renewed for the next write can never undo the one that abandons it.
	mu        sync.Mutex
	abandoned bool
	failed    bool

	stop     chan struct{}
	watching chan struct{}
}

// boundResponse starts watching the request for abandonment, which expires the
// deadline at once so that Close does not wait a parked write out. release
// must run before the handler returns.
func boundResponse(w http.ResponseWriter, inflight *proxy.InFlight, timeout time.Duration) *boundedResponse {
	b := &boundedResponse{
		w:        w,
		control:  http.NewResponseController(w),
		timeout:  timeout,
		stop:     make(chan struct{}),
		watching: make(chan struct{}),
	}
	go func() {
		defer close(b.watching)
		select {
		case <-inflight.Context().Done():
			b.abandon()
		case <-b.stop:
		}
	}()
	return b
}

func (b *boundedResponse) abandon() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.abandoned = true
	_ = b.control.SetWriteDeadline(time.Now())
}

// write sends raw to the client and flushes it, so the bytes are the kernel's
// before the deadline is lifted and nothing is left for the server to flush
// unbounded once the handler has returned.
func (b *boundedResponse) write(raw []byte) error {
	b.mu.Lock()
	if b.abandoned {
		b.mu.Unlock()
		return errClientGone
	}
	_ = b.control.SetWriteDeadline(time.Now().Add(b.timeout))
	b.mu.Unlock()

	if _, err := b.w.Write(raw); err != nil {
		return b.fail()
	}
	switch err := b.control.Flush(); {
	case err == nil:
		return nil
	case errors.Is(err, http.ErrNotSupported):
		return err
	default:
		return b.fail()
	}
}

func (b *boundedResponse) fail() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failed = true
	return errClientGone
}

// release joins the watcher and lifts the deadline, since the connection is
// the server's again once the handler returns and its next request must not
// inherit this one's. A response that was cut short keeps the expired
// deadline: the server closes that connection, and whatever it still tries to
// flush on the way fails rather than parks.
func (b *boundedResponse) release() {
	close(b.stop)
	<-b.watching
	if b.abandoned || b.failed {
		return
	}
	_ = b.control.SetWriteDeadline(time.Time{})
}
