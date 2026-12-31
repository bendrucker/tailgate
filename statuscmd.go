//go:build !js

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/config"
)

// statusTimeout covers the upstream probes, which run at once and are each
// bounded on their own.
const statusTimeout = 10 * time.Second

// statusCmd reads the running tailgate's state over the admin socket: what the
// admin page shows, for a script or an agent on the host.
type statusCmd struct {
	JSON bool `name:"json" help:"Print the report as JSON on stdout."`
}

func (c *statusCmd) Run(root *cli, out *streams) error {
	cfg, err := config.Load(root.Config)
	if err != nil {
		return fmt.Errorf("load config %s: %w", root.Config, err)
	}
	if cfg.Node.StateDir == "" {
		return errors.New("the config sets no node.state_dir, so tailgate has no admin socket to ask")
	}

	ctx, cancel := context.WithTimeout(context.Background(), statusTimeout)
	defer cancel()
	raw, err := admin.Status(ctx, admin.SocketPath(cfg.Node.StateDir))
	if err != nil {
		return err
	}
	var report statusReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return fmt.Errorf("read tailgate's answer: %w", err)
	}

	if c.JSON {
		fmt.Fprintf(out.stdout, "%s\n", raw)
	} else {
		printStatus(out.stdout, report)
	}
	if !healthy(report) {
		return errReported
	}
	return nil
}

// healthy is whether every upstream answered its probe and the latest reload,
// if any, applied.
func healthy(report statusReport) bool {
	if report.Reload != nil && report.Reload.Err != "" {
		return false
	}
	for _, u := range report.Upstreams {
		if !u.Check.OK {
			return false
		}
	}
	return true
}

func printStatus(w io.Writer, r statusReport) {
	fmt.Fprintf(w, "tailgate %s at %s:%d, consent %s, up since %s\n", r.Version, r.FQDN, r.Port, r.Consent, r.Started.Format(time.RFC3339))
	if r.Persistent {
		fmt.Fprintln(w, "tokens and passkeys persist in state_dir")
	} else {
		fmt.Fprintln(w, "tokens and passkeys are in memory only")
	}
	switch {
	case r.Reload == nil:
		fmt.Fprintln(w, "reload: none since start")
	case r.Reload.Err != "":
		fmt.Fprintf(w, "reload: refused at %s: %s\n", r.Reload.At.Format(time.RFC3339), r.Reload.Err)
	default:
		fmt.Fprintf(w, "reload: applied at %s\n", r.Reload.At.Format(time.RFC3339))
	}
	fmt.Fprintln(w, "upstreams:")
	for _, u := range r.Upstreams {
		state := "ok"
		if !u.Check.OK {
			state = "FAIL"
		}
		fmt.Fprintf(w, "  %-4s %s (%s %s): %s\n", state, u.Name, u.Transport, u.Target, u.Check.Detail)
	}
	fmt.Fprintln(w, "users:")
	for _, u := range r.Users {
		fmt.Fprintf(w, "  %s: %d passkeys, %d grants\n", u.Login, u.Passkeys, u.Grants)
	}
}
