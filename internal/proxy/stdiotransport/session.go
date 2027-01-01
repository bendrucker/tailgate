package stdiotransport

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/proxy"
)

// errDuplicateRequestID rejects a second in-flight request reusing a live
// JSON-RPC id, which would let one request steal another's response. Every id
// correlated on is minted here, so no caller can reach this: it is the
// invariant the minting upholds.
var errDuplicateRequestID = errors.New("stdiotransport: duplicate in-flight JSON-RPC id")

// session is one MCP session and the child serving it. The session id is bound
// to the identity that created it: the child is that caller's, and no other
// caller can reach it.
type session struct {
	id      string
	subject string
	logger  *slog.Logger

	child  Child
	exited chan struct{}

	mu sync.Mutex
	// pending holds every request the child has yet to answer, by the
	// correlation key of the id minted for it.
	pending map[string]*waiter
	// listeners are the open subscription streams the child's notifications
	// fan out to. They exist only under a stateless revision, where a
	// subscriptions/listen response stream is the sole path a server-initiated
	// notification has back to a client.
	listeners map[*listener]struct{}

	lastUsed atomic.Int64
	active   atomic.Int64

	// removed is guarded by the owning Transport's mutex, which is what makes
	// registration and teardown of a session that dies during spawn ordered.
	removed bool
}

// waiter is one request the child has yet to answer.
type waiter struct {
	// answer is buffered, so the reader hands a response over without waiting
	// on whoever asked.
	answer chan []byte
	// minted is the id the child knows the request by.
	minted json.RawMessage
	// caller keys the id the caller wrote, which is the only name the caller
	// has for the request. It is empty on a request tailgate originated.
	caller string
	// cancelled records that the child has been told to stop, and is guarded
	// by the session's mutex.
	cancelled bool
}

// outbound is one request on its way to the child under a minted id.
type outbound struct {
	line   []byte
	method string
	minted json.RawMessage
	key    string
	// caller keys the id the caller wrote, and is empty on a request tailgate
	// originated.
	caller string
}

// spawn starts the child and the goroutine draining its output. The caller owns
// supervision: nothing reaps the child until the transport starts it.
func (t *Transport) spawn(id string, caller auth.Identity) (*session, error) {
	logger := t.logger.With("session", id, "sub", caller.Subject)
	child, err := t.options.StartChild(caller, logger)
	if err != nil {
		return nil, err
	}

	s := &session{
		id:        id,
		subject:   caller.Subject,
		logger:    logger,
		child:     child,
		exited:    make(chan struct{}),
		pending:   make(map[string]*waiter),
		listeners: make(map[*listener]struct{}),
	}
	s.touch()
	go t.readChild(s)
	return s, nil
}

// readChild fans the child's output out to the requests waiting on it, and
// ends the session when that output ends in error: nothing can correlate a
// response any more, so leaving the session registered would strand every later
// request on the request timeout and hold the caller's cap slot.
func (t *Transport) readChild(s *session) {
	// The child's output is the only source a subscription stream has, so its
	// end is theirs. The handlers holding them are released here, since nothing
	// will write to their channels again.
	defer s.closeAllListeners()
	for line := range s.child.Messages() {
		s.deliver(line)
	}
	if err := s.child.Err(); err != nil {
		s.logger.Warn("stdio child output ended in error", "err", err)
		t.removeSession(s)
	}
}

func (s *session) deliver(line []byte) {
	msg, err := parseMessage(line)
	if err != nil {
		s.logger.Warn("stdio child emitted an unparseable message")
		return
	}
	if msg.IsNotification() {
		s.broadcast(msg.Line)
		return
	}
	if !msg.IsResponse() {
		// A server-initiated request has no HTTP response to ride on. Revisions
		// that allowed one carried it on a stream this transport never opens,
		// and 2026-07-28 removed the direction outright in favor of MRTR, where
		// the server asks for input inside its own result.
		s.logger.Debug("dropping server-initiated request from stdio child", "method", msg.Method)
		return
	}

	// The send happens under the lock, into a buffered channel that cannot
	// block. A waiter giving up therefore sees either its own live pending
	// entry or a response already in hand, never a response lost in between.
	s.mu.Lock()
	w, ok := s.pending[msg.Key]
	if ok {
		delete(s.pending, msg.Key)
		w.answer <- msg.Line
	}
	s.mu.Unlock()
	if !ok {
		s.logger.Debug("stdio child answered an unknown request id")
	}
}

// request carries a caller's request to the child under an id tailgate mints,
// and restores the caller's own id on the answer.
//
// Every caller's request is rewritten, because a caller's id space is not
// tailgate's to trust. Independent POSTs may all call themselves id 1, and a
// caller that hangs up mid-request and retries reuses an id the child is still
// working on. Correlating on the caller's id would let either request take the
// other's answer.
func (s *session) request(ctx context.Context, msg message, timeout time.Duration) ([]byte, error) {
	carried, err := s.substitute(msg)
	if err != nil {
		return nil, err
	}
	response, err := s.exchange(ctx, carried, timeout)
	if err != nil {
		return nil, err
	}
	return setID(response, msg.ID)
}

// mintedIDBytes is the randomness in a minted id. A caller that could predict
// one could name a request that is not its own, and the ids pass through the
// child, which may repeat one where a caller reads it. Sixteen bytes per id
// leaves nothing to predict from any number of them, and makes a collision
// between two requests in flight a matter of chance no cap needs to cover.
const mintedIDBytes = 16

// mintID returns an id no caller can collide with or guess, and the
// correlation key for it, so the two are always derived together. Every id
// this transport correlates on comes from here, whether it carries a caller's
// request or one tailgate originates.
func mintID() (json.RawMessage, string) {
	var raw [mintedIDBytes]byte
	rand.Read(raw[:])
	id := json.RawMessage(strconv.Quote("tailgate-" + base64.RawURLEncoding.EncodeToString(raw[:])))
	return id, correlationKey(id)
}

// substitute rewrites a caller's request under a minted id, keeping the key
// of the caller's own id so a cancellation naming it can be resolved.
func (s *session) substitute(msg message) (outbound, error) {
	minted, key := mintID()
	rewritten, err := setID(msg.Line, minted)
	if err != nil {
		return outbound{}, err
	}
	return outbound{line: rewritten, method: msg.Method, minted: minted, key: key, caller: msg.Key}, nil
}

// call issues a request tailgate originates on its own behalf rather than one
// it carries for a caller, which is how the child's era is settled before any
// caller's message reaches it.
func (s *session) call(ctx context.Context, method string, params any, timeout time.Duration) ([]byte, error) {
	minted, key := mintID()
	line, err := json.Marshal(map[string]any{
		"jsonrpc": jsonrpcVersion,
		"id":      minted,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, errInvalidMessage
	}
	return s.exchange(ctx, outbound{line: line, method: method, minted: minted, key: key}, timeout)
}

// await registers the wait for a request's answer before the request is sent,
// so an answer can never arrive ahead of whoever is waiting for it.
func (s *session) await(req outbound) (*waiter, error) {
	w := &waiter{answer: make(chan []byte, 1), minted: req.minted, caller: req.caller}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, duplicate := s.pending[req.key]; duplicate {
		return nil, errDuplicateRequestID
	}
	s.pending[req.key] = w
	return w, nil
}

// giveUp ends the wait for a request's answer, and reports whether the child
// still owes one. The reader hands an answer over under the same lock, so a
// wait that is giving up finds either its own entry or an answer already in
// hand, never one lost in between.
func (s *session) giveUp(key string) (unanswered bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, unanswered = s.pending[key]
	delete(s.pending, key)
	return unanswered
}

// subscribe carries a caller's request to the child without waiting for its
// answer, and reports the channel that answer will arrive on.
//
// It exists for the one method whose response completes the stream rather than
// the request: the send is bounded by timeout, but the answer may not come for
// as long as the subscription lasts, so the wait belongs to the handler
// relaying the stream rather than to an exchange deadline. release must run
// when that handler returns. A stream that ends before the child has answered
// is one its client ended, and the child is told, since nothing else would
// stop it emitting for a subscription no one holds.
func (s *session) subscribe(msg message, timeout time.Duration) (<-chan []byte, func(), error) {
	req, err := s.substitute(msg)
	if err != nil {
		return nil, nil, err
	}
	w, err := s.await(req)
	if err != nil {
		return nil, nil, err
	}
	if err := s.send(req.line, timeout); err != nil {
		s.giveUp(req.key)
		return nil, nil, err
	}
	release := func() {
		if s.giveUp(req.key) {
			s.stopAtChild(w, reasonAbandoned, timeout)
		}
	}
	return w.answer, release, nil
}

// notify sends a one-way message tailgate originates.
func (s *session) notify(method string, params any, timeout time.Duration) error {
	line, err := json.Marshal(map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return errInvalidMessage
	}
	return s.send(line, timeout)
}

// exchange sends a request and waits for the child's answer to it.
//
// A wait that runs out, or whose caller leaves, tells the child to stop. The
// handshake is the exception: a child that cannot complete it is ended, and
// the protocol forbids cancelling initialize.
func (s *session) exchange(ctx context.Context, req outbound, timeout time.Duration) ([]byte, error) {
	w, err := s.await(req)
	if err != nil {
		return nil, err
	}

	// abandon reports a failed wait, unless the response landed as the wait was
	// giving up.
	abandon := func(err error, reason string) ([]byte, error) {
		if !s.giveUp(req.key) {
			return <-w.answer, nil
		}
		if reason != "" && req.caller != "" && req.method != initializeMethod {
			s.stopAtChild(w, reason, timeout)
		}
		return nil, err
	}

	if err := s.send(req.line, timeout); err != nil {
		return abandon(err, "")
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case response := <-w.answer:
		return response, nil
	case <-s.exited:
		return abandon(fmt.Errorf("%w: stdio child exited", proxy.ErrUpstreamUnavailable), "")
	case <-timer.C:
		return abandon(proxy.ErrUpstreamTimeout, reasonTimedOut)
	case <-ctx.Done():
		return abandon(context.Cause(ctx), reasonAbandoned)
	}
}

func (s *session) send(line []byte, timeout time.Duration) error {
	return s.child.Send(line, timeout)
}

func (s *session) terminate() { s.child.Terminate() }

func (s *session) kill() { s.child.Kill() }

func (s *session) touch() { s.lastUsed.Store(time.Now().UnixNano()) }

func (s *session) begin() {
	s.active.Add(1)
	s.touch()
}

// finish records the completion time before releasing the request, so the
// reaper never sees an idle session with a stale timestamp.
func (s *session) finish() {
	s.touch()
	s.active.Add(-1)
}

func (s *session) idleSince(now time.Time, timeout time.Duration) bool {
	if s.active.Load() > 0 {
		return false
	}
	return now.Sub(time.Unix(0, s.lastUsed.Load())) >= timeout
}
