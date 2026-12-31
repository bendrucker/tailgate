package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/config"
)

// reloadTimeout covers a reload that builds stdio transports and waits on
// the reloader's lock behind another one.
const reloadTimeout = 30 * time.Second

// reloadCommand asks the running tailgate to reload its config file through
// the admin socket and reports whether it applied, which SIGHUP leaves to the
// log.
func reloadCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reload", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "tailgate.hujson", "path to the tailgate config file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "tailgate reload: unexpected argument %q\nRun 'tailgate -h' for usage.\n", flags.Arg(0))
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "tailgate reload: load config %s: %v\n", *configPath, err)
		return 1
	}
	if cfg.Node.StateDir == "" {
		fmt.Fprintln(stderr, "tailgate reload: the config sets no node.state_dir, so tailgate has no admin socket: send it SIGHUP instead")
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()
	if err := admin.Reload(ctx, admin.SocketPath(cfg.Node.StateDir)); err != nil {
		reason, _ := strings.CutPrefix(err.Error(), "reload: ")
		fmt.Fprintf(stderr, "tailgate reload: %s\n", reason)
		return 1
	}
	fmt.Fprintln(stdout, "configuration reloaded")
	return 0
}
