package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bendrucker/tailgate/internal/admin"
	"github.com/bendrucker/tailgate/internal/config"
)

// enroll asks the running tailgate for a passkey enrollment link and prints
// it. It reaches tailgate through the admin socket in node.state_dir, so it
// runs on the host as tailgate's user.
func enroll(args []string) {
	flags := flag.NewFlagSet("enroll", flag.ExitOnError)
	configPath := flags.String("config", "tailgate.hujson", "path to the tailgate config file")
	replace := flags.Bool("replace", false, "replace every passkey the person holds, for a lost device or a lost record")
	_ = flags.Parse(args)
	if flags.NArg() != 1 {
		refusef("tailgate enroll: name the person by their tailnet login, like tailgate enroll you@example.com")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tailgate enroll: load config %s: %v\n", *configPath, err)
		os.Exit(1)
	}
	if cfg.Node.StateDir == "" {
		fmt.Fprintln(os.Stderr, "tailgate enroll: the config sets no node.state_dir, so tailgate has no admin socket and enrolls a passkey on a person's first approval instead")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	url, err := admin.Enroll(ctx, admin.SocketPath(cfg.Node.StateDir), admin.EnrollRequest{Email: flags.Arg(0), Replace: *replace})
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tailgate enroll: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(url)
	fmt.Fprintln(os.Stderr, "Open the link from a tailnet device signed in as "+flags.Arg(0)+" within 15 minutes. It works once.")
}
