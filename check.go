//go:build !js

package main

import (
	"encoding/json"
	"fmt"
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

// checkCmd validates a config the way a start would before it joins the
// tailnet, without joining, spawning a child, or dialing an upstream.
type checkCmd struct {
	JSON bool `name:"json" help:"Print the result as JSON on stdout."`
}

func (c *checkCmd) Run(root *cli, out *streams) error {
	result := checkConfig(root.Config)
	switch {
	case c.JSON:
		if err := json.NewEncoder(out.stdout).Encode(result); err != nil {
			return err
		}
	case result.Valid:
		fmt.Fprintf(out.stdout, "%s is valid: consent %s, upstreams %v\n", result.Path, result.Consent, result.Upstreams)
	default:
		fmt.Fprintf(out.stderr, "tailgate check: %s\n", result.Error)
	}
	if !result.Valid {
		return errReported
	}
	return nil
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
