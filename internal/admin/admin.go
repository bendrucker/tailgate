// Package admin serves tailgate's local control socket and the client the
// tailgate command uses to reach it.
//
// The socket lives in node.state_dir, which tailgate requires to be readable
// only by its owner, so reaching the socket at all is the authentication.
// It carries one operation: creating a passkey enrollment code.
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// socketName is the control socket's file name inside node.state_dir.
const socketName = "admin.sock"

// maxSocketPath is the longest socket path every supported platform binds:
// sun_path holds 104 bytes on macOS, including its terminator.
const maxSocketPath = 103

// enrollmentsPath creates an enrollment code.
const enrollmentsPath = "/enrollments"

// SocketPath is the control socket inside stateDir.
func SocketPath(stateDir string) string {
	return filepath.Join(stateDir, socketName)
}

// Enroller creates enrollment codes. *authserver.Server implements it.
type Enroller interface {
	CreateEnrollment(email string, replace bool) (string, error)
}

// EnrollRequest asks for an enrollment code for the person whose tailnet
// login name is Email.
type EnrollRequest struct {
	Email   string `json:"email"`
	Replace bool   `json:"replace"`
}

type enrollResponse struct {
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
}

// Listen binds the control socket at path until ctx ends. A socket left by an earlier
// process is removed first, since nothing else writes in the state directory.
func Listen(ctx context.Context, path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("admin: socket path %s is %d bytes, longer than the %d a socket address holds: use a shorter node.state_dir", path, len(path), maxSocketPath)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("admin: remove stale socket: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("admin: listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("admin: restrict socket: %w", err)
	}
	return ln, nil
}

// Server serves the control API for enroller.
func Server(enroller Enroller, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+enrollmentsPath, func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, enrollResponse{Error: "malformed request"})
			return
		}
		url, err := enroller.CreateEnrollment(req.Email, req.Replace)
		if err != nil {
			logger.Warn("refusing an enrollment code", "err", err)
			writeJSON(w, http.StatusBadRequest, enrollResponse{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, enrollResponse{URL: url})
	})
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

func writeJSON(w http.ResponseWriter, status int, body enrollResponse) {
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

// Enroll asks the tailgate serving on the socket at path for an enrollment
// code and returns the link that redeems it.
func Enroll(ctx context.Context, path string, req EnrollRequest) (string, error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tailgate"+enrollmentsPath, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("reach tailgate at %s (is it running with this node.state_dir?): %w", path, err)
	}
	defer resp.Body.Close()
	var answer enrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&answer); err != nil {
		return "", fmt.Errorf("read tailgate's answer: %w", err)
	}
	if answer.Error != "" {
		return "", errors.New(answer.Error)
	}
	return answer.URL, nil
}
