package authserver

import (
	"net/http"
	"strings"
)

// maxReportField bounds each field of a failure report in the log. The
// browser's own messages are a sentence, so a longer one is cut.
const maxReportField = 512

// servePasskeyFailure logs a passkey ceremony that the consent page's script
// saw fail. A browser that refuses or cancels the ceremony never posts the
// form, so without this report the server sees a consent page and then
// nothing. Logging is all it does, so the pending request is left for the
// person to retry from the same page.
func (s *Server) servePasskeyFailure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	pending, ok := s.pending.peek(r.PostForm.Get("request"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	identity, err := s.profile.identify(r)
	if err != nil || identity.Subject != pending.subject {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.logger.Warn("passkey ceremony failed in the browser",
		"client_id", logValue(pending.clientID),
		"upstream", logValue(pending.upstream),
		"sub", identity.Subject,
		"enroll", pending.passkey.registers(),
		"error", reportField(r.PostForm.Get("name")),
		"message", reportField(r.PostForm.Get("message")),
		"user_agent", reportField(r.UserAgent()),
	)
	w.WriteHeader(http.StatusNoContent)
}

func reportField(s string) string {
	if len(s) > maxReportField {
		s = strings.ToValidUTF8(s[:maxReportField], "")
	}
	return logValue(s)
}
