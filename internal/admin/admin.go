// Package admin serves tailgate's local control socket and the client the
// tailgate command uses to reach it.
//
// The socket lives in node.state_dir, which tailgate requires to be readable
// only by its owner, so reaching the socket at all is the authentication.
// It carries creating a passkey enrollment code, reloading the config file,
// and reporting status.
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

const (
	enrollmentsPath = "/enrollments"
	reloadPath      = "/reload"
	statusPath      = "/status"
)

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

type answer struct {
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

// Reloader reloads the config file and reports why it refused, if it did.
// *reloader in package main implements it.
type Reloader interface {
	Reload() error
}

// StatusFunc reports the running process's state as a JSON-encodable value,
// or an error while there is nothing to report yet.
type StatusFunc func(context.Context) (any, error)

// Server serves the control API.
func Server(enroller Enroller, reloader Reloader, status StatusFunc, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+enrollmentsPath, func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, answer{Error: "malformed request"})
			return
		}
		url, err := enroller.CreateEnrollment(req.Email, req.Replace)
		if err != nil {
			logger.Warn("refusing an enrollment code", "err", err)
			writeJSON(w, http.StatusBadRequest, answer{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, answer{URL: url})
	})
	mux.HandleFunc("POST "+reloadPath, func(w http.ResponseWriter, _ *http.Request) {
		if err := reloader.Reload(); err != nil {
			writeJSON(w, http.StatusConflict, answer{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, answer{})
	})
	mux.HandleFunc("GET "+statusPath, func(w http.ResponseWriter, r *http.Request) {
		report, err := status(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, answer{Error: err.Error()})
			return
		}
		encoded, err := json.Marshal(report)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, answer{Error: err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	})
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

func writeJSON(w http.ResponseWriter, status int, body answer) {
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
	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	got, err := post(ctx, path, enrollmentsPath, body)
	return got.URL, err
}

// Reload asks the tailgate serving on the socket at path to reload its config
// file, and returns the reason when it refuses.
func Reload(ctx context.Context, path string) error {
	_, err := post(ctx, path, reloadPath, nil)
	return err
}

// maxStatus bounds a status report, which lists every upstream.
const maxStatus = 1 << 20

// Status asks the tailgate serving on the socket at path for its status
// report, as the JSON it sent.
func Status(ctx context.Context, path string) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://tailgate"+statusPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := socketClient(path).Do(req)
	if err != nil {
		return nil, unreachable(path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStatus))
	if err != nil {
		return nil, fmt.Errorf("read tailgate's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var got answer
		if err := json.Unmarshal(raw, &got); err != nil || got.Error == "" {
			return nil, fmt.Errorf("tailgate answered %s", resp.Status)
		}
		return nil, errors.New(got.Error)
	}
	return raw, nil
}

func socketClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}
}

func unreachable(path string, err error) error {
	return fmt.Errorf("reach tailgate at %s (is it running with this node.state_dir?): %w", path, err)
}

func post(ctx context.Context, path, endpoint string, body []byte) (answer, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tailgate"+endpoint, bytes.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := socketClient(path).Do(httpReq)
	if err != nil {
		return answer{}, unreachable(path, err)
	}
	defer resp.Body.Close()
	var got answer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&got); err != nil {
		return answer{}, fmt.Errorf("read tailgate's answer: %w", err)
	}
	if got.Error != "" {
		return answer{}, errors.New(got.Error)
	}
	return got, nil
}
