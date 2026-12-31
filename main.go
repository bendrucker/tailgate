// Command tailgate fronts MCP servers behind Tailscale Funnel, issuing and
// verifying its own OAuth tokens.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/tsnetserver"
)

const usageHeader = `tailgate fronts MCP servers behind Tailscale Funnel. It joins the tailnet as
its own node, issues and verifies the OAuth tokens its clients present, and
proxies authorized requests to HTTP and stdio MCP upstreams at /mcp/<name>.

Usage:
  tailgate [flags]                  serve the configured upstreams
  tailgate check [flags]            validate the config without joining the tailnet
  tailgate reload [flags]           reload the running tailgate's config and report the outcome
  tailgate enroll [flags] <login>   print a link that enrolls a passkey for <login>

Flags:
`

const usageFooter = `
Set TS_AUTHKEY to join the tailnet on the first start. The node key then
persists in node.state_dir, so later starts do not log in again.
`

// refusef reports a bad invocation and exits. Both entry points to it are usage
// errors rather than runtime failures, so they share an exit code distinct from
// the one a failed serve returns.
func refusef(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	fmt.Fprintln(os.Stderr, "Run 'tailgate -h' for usage.")
	os.Exit(2)
}

// usage brackets PrintDefaults so the flag list is generated from the flags
// main registers and cannot drift from them.
func usage() {
	out := flag.CommandLine.Output()
	fmt.Fprint(out, usageHeader)
	flag.PrintDefaults()
	fmt.Fprint(out, usageFooter)
}

func main() {
	configPath := flag.String("config", "tailgate.hujson", "path to the tailgate config file")
	openLogin := flag.Bool("open-login", false, "open the interactive login URL in the default browser when the node has no auth key")
	flag.CommandLine.Usage = usage

	// Serving is the default, so a deployment's command line stays
	// `tailgate -config ...`. A leading argument that is not a flag has to name
	// a command: falling through on a misspelled one starts serving.
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		switch os.Args[1] {
		case "help":
			flag.CommandLine.SetOutput(os.Stdout)
			usage()
			return
		case "check":
			os.Exit(check(os.Args[2:], os.Stdout, os.Stderr))
		case "reload":
			os.Exit(reloadCommand(os.Args[2:], os.Stdout, os.Stderr))
		case "enroll":
			enroll(os.Args[2:])
			return
		default:
			refusef("tailgate: unknown command %q", os.Args[1])
		}
	}

	flag.Parse()

	// The dispatch above only sees a command in the first argument. flag.Parse
	// stops at the first non-flag rather than reporting it, so one written after
	// the flags would otherwise fall through and start serving.
	if flag.NArg() > 0 {
		refusef("tailgate: unexpected argument %q", flag.Arg(0))
	}

	// The level starts at info for the load and then follows the file, which
	// a reload can change on the running process.
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level, ReplaceAttr: levelNames}))
	slog.SetDefault(logger)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("load config", "path", *configPath, "err", err)
		os.Exit(1)
	}
	level.Set(cfg.LogLevel)

	// The node is built here and handed to serve, which owns its lifecycle
	// from the join through the shutdown that closes it.
	node, err := tsnetserver.New(tsnetserver.Config{
		Hostname:     cfg.Node.Hostname,
		StateDir:     cfg.Node.StateDir,
		Port:         cfg.Node.Port,
		Tags:         cfg.Node.Tags,
		Logger:       logger,
		OpenLoginURL: *openLogin,
	})
	if err != nil {
		logger.Error("configure tailnet node", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = serve(ctx, logger, node, node.Identify, cfg, options{OpenLoginURL: *openLogin, ConfigPath: *configPath, Level: level})
	stop()
	// A canceled context is the signal that asked tailgate to stop, so it
	// reports the shutdown it completed rather than a failure.
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("tailgate exited", "err", err)
		os.Exit(1)
	}
	logger.Info("tailgate stopped")
}

// levelNames writes config.LevelTrace as TRACE, which slog would otherwise
// spell DEBUG-4.
func levelNames(_ []string, a slog.Attr) slog.Attr {
	if a.Key == slog.LevelKey {
		if level, ok := a.Value.Any().(slog.Level); ok && level == config.LevelTrace {
			a.Value = slog.StringValue("TRACE")
		}
	}
	return a
}
