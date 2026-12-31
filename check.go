package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/bendrucker/tailgate/internal/audit"
	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/config"
	"github.com/bendrucker/tailgate/internal/resource"
)

// placeholderTailnet fills an unset node.tailnet, whose name tailgate learns
// only by joining.
const placeholderTailnet = "tailnet.invalid"

type checkResult struct {
	Path      string   `json:"path"`
	Valid     bool     `json:"valid"`
	Error     string   `json:"error,omitempty"`
	Consent   string   `json:"consent,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
}

// check validates a config the way a start would before it joins the tailnet,
// without joining, spawning a child, or dialing an upstream.
func check(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "tailgate.hujson", "path to the tailgate config file")
	asJSON := flags.Bool("json", false, "print the result as JSON on stdout")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "tailgate check: unexpected argument %q\nRun 'tailgate -h' for usage.\n", flags.Arg(0))
		return 2
	}

	result := checkConfig(*configPath)
	switch {
	case *asJSON:
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			fmt.Fprintf(stderr, "tailgate check: %v\n", err)
			return 1
		}
	case result.Valid:
		fmt.Fprintf(stdout, "%s is valid: consent %s, upstreams %v\n", result.Path, result.Consent, result.Upstreams)
	default:
		fmt.Fprintf(stderr, "tailgate check: %s\n", result.Error)
	}
	if !result.Valid {
		return 1
	}
	return 0
}

func checkConfig(path string) checkResult {
	result := checkResult{Path: path}
	cfg, err := config.Load(path)
	if err == nil {
		err = buildOffline(cfg)
	}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Valid = true
	result.Consent = cfg.Consent.Profile()
	result.Upstreams = upstreamNames(cfg)
	return result
}

// buildOffline runs the startup steps that don't need the network: building
// the ingress, which checks state_dir and loads certificate files, and the
// router a reload would build.
func buildOffline(cfg *config.Config) error {
	discard := slog.New(slog.DiscardHandler)
	in, _, err := newIngress(cfg, discard, false)
	if err != nil {
		return err
	}
	defer in.Close()

	host := offlineHost(cfg)
	port, err := publicPort(cfg, host)
	if err != nil {
		return err
	}
	urls, err := resource.NewURLs(host, port)
	if err != nil {
		return err
	}
	rt, err := handler(cfg, urls, auth.NewTokens(), nil, discard, audit.New(discard))
	if err != nil {
		return err
	}
	return rt.Close()
}

// offlineHost is the host the ingress would report once up, or a stand-in
// when only joining the tailnet can tell.
func offlineHost(cfg *config.Config) string {
	public, _, hasPublic := cfg.Ingress.Public()
	switch {
	case cfg.Ingress.ModeName() == config.IngressTLS:
		return public
	case cfg.Node.FQDN() != "":
		return cfg.Node.FQDN()
	case hasPublic:
		return public
	default:
		return cfg.Node.Hostname + "." + placeholderTailnet
	}
}
