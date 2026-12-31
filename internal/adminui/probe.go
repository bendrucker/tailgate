package adminui

import (
	"context"
	"net"
	"os/exec"
	"sync"
	"time"

	"github.com/bendrucker/tailgate/internal/config"
)

// probeTimeout bounds each reachability check, so one stalled upstream does
// not stall the page.
const probeTimeout = 2 * time.Second

// Check is whether tailgate could reach an upstream when the page loaded.
type Check struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Target is where an upstream points, as an operator reads it.
func Target(u config.Upstream) string {
	switch {
	case u.Transport == config.TransportStdio:
		return u.Command
	case u.Socket != "":
		return u.Socket + " " + u.URL.Path
	default:
		return u.URL.String()
	}
}

// Probe checks every upstream at once: an HTTP upstream by opening a
// connection to it, and a stdio one by finding its command. A probe sends no
// bytes and starts no MCP session.
func Probe(ctx context.Context, upstreams []config.Upstream) []Check {
	checks := make([]Check, len(upstreams))
	var wg sync.WaitGroup
	for i, u := range upstreams {
		wg.Go(func() { checks[i] = probe(ctx, u) })
	}
	wg.Wait()
	return checks
}

func probe(ctx context.Context, u config.Upstream) Check {
	if u.Transport == config.TransportStdio {
		path, err := exec.LookPath(u.Command)
		if err != nil {
			return Check{Detail: err.Error()}
		}
		return Check{OK: true, Detail: path}
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	network, addr := "tcp", u.URL.Host
	if u.Socket != "" {
		network, addr = "unix", u.Socket
	} else if u.URL.Port() == "" {
		addr = net.JoinHostPort(u.URL.Hostname(), map[string]string{"http": "80", "https": "443"}[u.URL.Scheme])
	}
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return Check{Detail: err.Error()}
	}
	_ = conn.Close()
	return Check{OK: true, Detail: "connected in " + time.Since(start).Round(time.Millisecond).String()}
}
