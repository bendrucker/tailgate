//go:build !js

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
	Login   string `arg:"" help:"The person's login: their tailnet login, or their email in consent.people, like you@example.com."`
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
	fmt.Fprintln(out.stderr, enrollHint(cfg.Consent, e.Login))
	return nil
}

// enrollHint tells the operator how the person opens the link, which under
// the passkey profile is any browser, so only the person should get it.
func enrollHint(consent config.Consent, login string) string {
	if consent.Profile() == config.IdentityPasskey {
		return "Send the link only to " + login + ": the first browser to open it within 15 minutes enrolls a passkey for them. It works once."
	}
	return "Open the link from a tailnet device signed in as " + login + " within 15 minutes. It works once."
}
