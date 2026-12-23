package stdiotransport

import (
	"encoding/json"
	"time"
)

// cancelledMethod is the notification that tells the receiver to stop work on
// a request, which it names by JSON-RPC id.
const cancelledMethod = "notifications/cancelled"

// cancelNoticeTimeout bounds the send that tells a child to stop. The notice
// is a courtesy on a path that has already given the request up, so it does
// not get a second exchange timeout to hold the handler for.
const cancelNoticeTimeout = 5 * time.Second

// Why a child is told to stop work tailgate itself gave up on.
const (
	reasonAbandoned = "the caller abandoned the request"
	reasonTimedOut  = "the request timed out"
)

// forward carries a caller's notification to the child.
//
// A notification carries no id for tailgate to replace, but it is re-encoded
// all the same, so it reaches the child's line-framed input escaped exactly as
// a request does: no line or paragraph separator inside a string survives as
// a raw character for a lenient reader to split the frame on.
//
// A cancellation is the exception to carrying it as written, since what it
// names is an id, and the id a caller knows a request by never reached the
// child.
func (s *session) forward(msg message, timeout time.Duration) error {
	if msg.Method == cancelledMethod {
		return s.forwardCancellation(msg, timeout)
	}
	line, err := reencode(msg.Line)
	if err != nil {
		return err
	}
	return s.send(line, timeout)
}

// forwardCancellation rewrites a caller's cancellation to name the id the
// child knows the request by, and drops one that names no request this caller
// has in flight.
//
// Forwarded as written it would do nothing, since the child has never seen the
// caller's id, or do harm: a minted id named directly would cancel a request
// that is another client's on a child an identity's clients share. Looking the
// id up among the caller's own requests is what rules both out. A caller id is
// not unique among them, so every request in flight under it is cancelled.
func (s *session) forwardCancellation(msg message, timeout time.Duration) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(msg.Line, &fields); err != nil {
		return errInvalidMessage
	}
	// Params that are absent or no object name no request, and decode to
	// nothing here, which the lookup below then finds nothing under.
	var params map[string]json.RawMessage
	_ = json.Unmarshal(fields["params"], &params)

	targets := s.claimCancellation(correlationKey(params["requestId"]))
	if len(targets) == 0 {
		s.logger.Debug("dropping a cancellation that names none of the caller's requests in flight")
		return nil
	}
	for _, minted := range targets {
		params["requestId"] = minted
		rewritten, err := json.Marshal(params)
		if err != nil {
			return errInvalidMessage
		}
		fields["params"] = rewritten
		line, err := json.Marshal(fields)
		if err != nil {
			return errInvalidMessage
		}
		if err := s.send(line, timeout); err != nil {
			return err
		}
	}
	return nil
}

// claimCancellation returns the minted id of every request in flight that its
// caller knows by the id caller keys, and records each as cancelled so that
// giving the request up later does not tell the child a second time.
func (s *session) claimCancellation(caller string) []json.RawMessage {
	if caller == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var targets []json.RawMessage
	for _, w := range s.pending {
		if w.caller == caller && !w.cancelled {
			w.cancelled = true
			targets = append(targets, w.minted)
		}
	}
	return targets
}

// stopAtChild tells the child that nothing is waiting on a request any more,
// unless its caller already has. A child told nothing works an abandoned
// request to completion, which for a tool call may be minutes of it.
func (s *session) stopAtChild(w *waiter, reason string, timeout time.Duration) {
	s.mu.Lock()
	told := w.cancelled
	w.cancelled = true
	s.mu.Unlock()
	if told {
		return
	}
	params := map[string]any{"requestId": w.minted, "reason": reason}
	if err := s.notify(cancelledMethod, params, min(timeout, cancelNoticeTimeout)); err != nil {
		s.logger.Debug("stdio child was not told its request was abandoned", "err", err)
	}
}

// reencode writes a JSON-RPC message back out through the encoder every
// rewritten message goes through.
func reencode(line []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(line, &fields); err != nil {
		return nil, errInvalidMessage
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, errInvalidMessage
	}
	return encoded, nil
}
