package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/config"
)

// enrollCmd asks the running tailgate for a passkey enrollment link and prints
// it. It reaches tailgate through the admin socket in node.state_dir, so it
// runs on the host as tailgate's user.
type enrollCmd struct {
	Replace bool   `help:"Replace every passkey the person holds, for a lost device or a lost record."`
	Login   string `arg:"" help:"The person's tailnet login, like you@example.com."`
}

func (e *enrollCmd) Run(root *cli, out *streams) error {
	cfg, err := config.Load(root.Config)
	if err != nil {
		return fmt.Errorf("load config %s: %w", root.Config, err)
	}
	if cfg.Node.StateDir == "" {
		return errors.New("the config sets no node.state_dir, so tailgate has no admin socket and enrolls a passkey on a person's first approval instead")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	url, err := admin.Enroll(ctx, admin.SocketPath(cfg.Node.StateDir), admin.EnrollRequest{Email: e.Login, Replace: e.Replace})
	cancel()
	if err != nil {
		return err
	}
	fmt.Fprintln(out.stdout, url)
	fmt.Fprintln(out.stderr, "Open the link from a tailnet device signed in as "+e.Login+" within 15 minutes. It works once.")
	return nil
}
