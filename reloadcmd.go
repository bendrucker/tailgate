//go:build !js

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/config"
)

// reloadTimeout covers a reload that builds stdio transports and waits on
// the reloader's lock behind another one.
const reloadTimeout = 30 * time.Second

// reloadCmd asks the running tailgate to reload its config file through the
// admin socket and reports whether it applied, which SIGHUP leaves to the log.
type reloadCmd struct{}

func (reloadCmd) Run(root *cli, out *streams) error {
	cfg, err := config.Load(root.Config)
	if err != nil {
		return fmt.Errorf("load config %s: %w", root.Config, err)
	}
	if cfg.Node.StateDir == "" {
		return errors.New("the config sets no node.state_dir, so tailgate has no admin socket: send it SIGHUP instead")
	}

	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()
	if err := admin.Reload(ctx, admin.SocketPath(cfg.Node.StateDir)); err != nil {
		reason, _ := strings.CutPrefix(err.Error(), "reload: ")
		return errors.New(reason)
	}
	fmt.Fprintln(out.stdout, "configuration reloaded")
	return nil
}
