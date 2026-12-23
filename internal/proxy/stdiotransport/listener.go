package stdiotransport

import (
	"fmt"

	"github.com/bendrucker/tailgate/internal/proxy"
)

// notificationBuffer is how many notifications a subscription stream may fall
// behind by. Beyond it the stream is closed rather than trimmed: this revision
// removed stream resumption, so a client cannot ask for what it missed, and a
// silently thinned stream is worse than one that visibly ends and can be
// reopened.
const notificationBuffer = 64

// listener is one open subscriptions/listen stream.
type listener struct {
	// notifications carries the child's messages to the HTTP handler serving
	// the stream. Sends never block the child's reader: a full channel closes
	// the stream instead.
	notifications chan []byte
	// overflowed records that the stream ended because the reader fell behind,
	// so the handler can say so rather than report a clean close.
	overflowed bool
	closed     bool
}

// listen registers a subscription stream, up to max of them on this child. The
// returned func unregisters it and must run when the HTTP handler serving the
// stream returns.
//
// max is the transport's MaxSessions, which bounds children per identity
// everywhere else and bounds concurrent streams on one child here. The two
// quantities differ: a stream costs no process, but it is exempt from the
// exchange timeout and holds its child off the idle sweep for as long as it
// stays open, so it needs a bound of its own.
//
// The registry is the count, and a stream stays in it until the handler
// serving it returns. One closed here for falling behind, or because the
// child's output ended, can be delivered nothing further, but its handler may
// still be writing to a client that has stopped reading, and a slot freed
// before then would let that client hold more handlers than the bound allows.
func (s *session) listen(limit int) (*listener, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.listeners) >= limit {
		return nil, nil, fmt.Errorf("%w: %d subscription streams", proxy.ErrCapExceeded, limit)
	}
	l := &listener{notifications: make(chan []byte, notificationBuffer)}
	s.listeners[l] = struct{}{}
	return l, func() { s.unlisten(l) }, nil
}

func (s *session) unlisten(l *listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.listeners[l]; !ok {
		return
	}
	delete(s.listeners, l)
	s.closeLocked(l)
}

// broadcast fans one notification out to every open subscription stream.
//
// It runs on the child's reader goroutine, which must never block: a stalled
// reader stops correlating every other caller's responses. A stream whose
// reader has fallen a full buffer behind is therefore closed, and its client
// reopens.
func (s *session) broadcast(line []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delivered := false
	for l := range s.listeners {
		if l.closed {
			continue
		}
		delivered = true
		select {
		case l.notifications <- line:
		default:
			s.logger.Warn("subscription stream fell behind, closing it")
			l.overflowed = true
			s.closeLocked(l)
		}
	}
	if !delivered {
		s.logger.Debug("dropping notification with no open subscription stream")
	}
}

// closeAllListeners ends every open subscription stream, which is what
// releases their handlers when the child goes away.
func (s *session) closeAllListeners() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for l := range s.listeners {
		s.closeLocked(l)
	}
}

// closeLocked closes a listener's channel once. The caller holds s.mu, which
// is also what broadcast holds, so no send can be in progress.
func (s *session) closeLocked(l *listener) {
	if l.closed {
		return
	}
	l.closed = true
	close(l.notifications)
}

// overflowedStream reports whether the stream ended because its reader fell
// behind rather than because the caller or the child ended it.
func (s *session) overflowedStream(l *listener) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return l.overflowed
}
