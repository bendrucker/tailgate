//go:build !js

// Command tailgate fronts MCP servers behind Tailscale Funnel, issuing and
// verifying its own OAuth tokens.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/alecthomas/kong"

	"github.com/bendrucker/tailgate/internal/authserver"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/tlsingress"
	"github.com/bendrucker/tailgate/internal/tsnetserver"
)

const description = `tailgate fronts MCP servers behind Tailscale Funnel. It joins the tailnet as its own node, issues and verifies the OAuth tokens its clients present, and proxies authorized requests to HTTP and stdio MCP upstreams at /mcp/<name>.

Set TS_AUTHKEY to join the tailnet on the first start. The node key then persists in node.state_dir, so later starts do not log in again.`

// cli is the command line. Serving is the default command, so a deployment's
// command line stays `tailgate --config ...`.
type cli struct {
	Config string `short:"c" default:"tailgate.hujson" placeholder:"PATH" help:"Path to the tailgate config file."`

	Serve  serveCmd  `cmd:"" default:"withargs" help:"Serve the configured upstreams (the default)."`
	Check  checkCmd  `cmd:"" help:"Validate the config without joining the tailnet."`
	Reload reloadCmd `cmd:"" help:"Reload the running tailgate's config and report the outcome."`
	Status statusCmd `cmd:"" help:"Report the running tailgate's status and upstream health."`
	Enroll enrollCmd `cmd:"" help:"Print a link that enrolls a passkey for <login>."`
}

// usageExit is the exit code for a bad invocation. A command that runs and
// fails exits 1 instead.
const usageExit = 2

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var c cli
	exit := -1
	parser, err := kong.New(&c,
		kong.Name("tailgate"),
		kong.Description(description),
		kong.Writers(stdout, stderr),
		kong.Exit(func(code int) { exit = code }),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
	)
	if err != nil {
		panic(err)
	}

	// `tailgate help` asks for the same usage as --help.
	if len(args) > 0 && args[0] == "help" {
		args = append([]string{"--help"}, args[1:]...)
	}
	if err := refuseSingleDash(parser.Model.Node, args); err != nil {
		return refuse(stderr, err, "tailgate")
	}

	kctx, err := parser.Parse(args)
	if exit >= 0 {
		// --help printed usage and asked to exit.
		return exit
	}
	if err != nil {
		if parseErr, ok := errors.AsType[*kong.ParseError](err); ok {
			return refuse(stderr, err, commandName(parseErr.Context))
		}
		return refuse(stderr, err, "tailgate")
	}
	if err := kctx.Run(&c, &streams{stdout: stdout, stderr: stderr}); err != nil {
		if !errors.Is(err, errReported) {
			fmt.Fprintf(stderr, "%s: %v\n", commandName(kctx), err)
		}
		return 1
	}
	return 0
}

// streams are the writers a command prints to, which tests replace.
type streams struct {
	stdout, stderr io.Writer
}

// errReported is returned by a command that has already logged its failure.
var errReported = errors.New("reported")

func refuse(stderr io.Writer, err error, command string) int {
	fmt.Fprintf(stderr, "%s: %v\n", command, err)
	fmt.Fprintf(stderr, "Run '%s --help' for usage.\n", command)
	return usageExit
}

// commandName is the command the arguments selected, like "tailgate enroll",
// without the positional placeholders Kong's own Command includes.
func commandName(kctx *kong.Context) string {
	if kctx == nil {
		return "tailgate"
	}
	if cmd := kctx.Selected(); cmd != nil && cmd.Tag.Default == "" {
		return "tailgate " + cmd.Name
	}
	return "tailgate"
}

// refuseSingleDash names the fix for a long flag spelled with one dash, as Go's
// flag package accepted. POSIX parsing would otherwise read -config as -c with
// the value "onfig" and fail somewhere less obvious.
func refuseSingleDash(root *kong.Node, args []string) error {
	long := map[string]bool{}
	var collect func(*kong.Node)
	collect = func(n *kong.Node) {
		for _, f := range n.Flags {
			long[f.Name] = true
		}
		for _, child := range n.Children {
			collect(child)
		}
	}
	collect(root)

	for _, arg := range args {
		if arg == "--" {
			return nil
		}
		if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' {
			continue
		}
		name, _, _ := strings.Cut(arg[1:], "=")
		if long[name] {
			return fmt.Errorf("%s takes two dashes: -%s", arg, arg)
		}
	}
	return nil
}

type serveCmd struct {
	OpenLogin bool `help:"Open the interactive login URL in the default browser when the node has no auth key."`
}

func (s *serveCmd) Run(root *cli, out *streams) error {
	// The level starts at info for the load and then follows the file, which
	// a reload can change on the running process.
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewJSONHandler(out.stderr, &slog.HandlerOptions{Level: level, ReplaceAttr: levelNames}))
	slog.SetDefault(logger)

	cfg, err := config.Load(root.Config)
	if err != nil {
		logger.Error("load config", "path", root.Config, "err", err)
		return errReported
	}
	level.Set(cfg.LogLevel)

	// The ingress is built here and handed to serve, which owns its
	// lifecycle from bringing it up through the shutdown that closes it.
	in, identify, err := newIngress(cfg, logger, s.OpenLogin)
	if err != nil {
		logger.Error("configure ingress", "mode", cfg.Ingress.ModeName(), "err", err)
		return errReported
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = serve(ctx, logger, in, identify, cfg, options{OpenLoginURL: s.OpenLogin, ConfigPath: root.Config, Level: level})
	stop()
	// A canceled context is the signal that asked tailgate to stop, so it
	// reports the shutdown it completed rather than a failure.
	if err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("tailgate exited", "err", err)
		return errReported
	}
	logger.Info("tailgate stopped")
	return nil
}

// newIngress builds the configured ingress, and the tailnet identity source
// when there is a tailnet: TLS ingress has none, and its config requires the
// passkey profile, which needs none.
func newIngress(cfg *config.Config, logger *slog.Logger, openLogin bool) (ingress, authserver.Identify, error) {
	// The admin socket's only authentication is that this directory is
	// tailgate's alone, whichever ingress serves.
	if err := config.OwnerOnlyDir(cfg.Node.StateDir, "the token file, the admin socket, and the ACME account key"); err != nil {
		return nil, nil, err
	}
	if cfg.Ingress.ModeName() == config.IngressTLS {
		host, port, _ := cfg.Ingress.Public()
		srv, err := tlsingress.New(tlsingress.Config{
			Listen:    cfg.Ingress.Listen,
			Host:      host,
			Port:      port,
			CertFile:  cfg.Ingress.CertFile,
			KeyFile:   cfg.Ingress.KeyFile,
			CacheDir:  filepath.Join(cfg.Node.StateDir, "acme"),
			ACMEEmail: cfg.Ingress.ACMEEmail,
			Relays:    cfg.Ingress.Relays(),
			Logger:    logger,
		})
		if err != nil {
			return nil, nil, err
		}
		return tlsIngress{endpoint: srv, host: host, port: port}, nil, nil
	}
	node, err := tsnetserver.New(tsnetserver.Config{
		Hostname:     cfg.Node.Hostname,
		StateDir:     cfg.Node.StateDir,
		Port:         cfg.Node.Port,
		Tags:         cfg.Node.Tags,
		Logger:       logger,
		OpenLoginURL: openLogin,
	})
	if err != nil {
		return nil, nil, err
	}
	in := funnel{endpoint: node, tailnet: node, node: cfg.Node, public: cfg.Ingress, timeout: joinTimeoutFor(options{OpenLoginURL: openLogin})}
	return in, node.Identify, nil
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
