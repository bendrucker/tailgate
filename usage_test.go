package main

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// wantRootUsage is the published help text. It is spelled out here so that a
// change to the generated flag block shows up as a diff against what a user
// reads.
const wantRootUsage = `Usage: tailgate <command> [flags]

tailgate fronts MCP servers behind Tailscale Funnel. It joins the tailnet as its
own node, issues and verifies the OAuth tokens its clients present, and proxies
authorized requests to HTTP and stdio MCP upstreams at /mcp/<name>.

Set TS_AUTHKEY to join the tailnet on the first start. The node key then
persists in node.state_dir, so later starts do not log in again.

Flags:
  -h, --help           Show context-sensitive help.
  -c, --config=PATH    Path to the tailgate config file.

Commands:
  serve     Serve the configured upstreams (the default).
  check     Validate the config without joining the tailnet.
  reload    Reload the running tailgate's config and report the outcome.
  status    Report the running tailgate's status and upstream health.
  enroll    Print a link that enrolls a passkey for <login>.

Run "tailgate <command> --help" for more information on a command.
`

// TestDispatch covers the argument handling run performs before any command
// starts, including the exit codes. A misspelled subcommand used to fall
// through to the serve path and start serving.
func TestDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{
			name:   "help prints usage to stdout",
			args:   []string{"help"},
			stdout: wantRootUsage,
		},
		{
			name:   "flag help prints usage to stdout",
			args:   []string{"-h"},
			stdout: wantRootUsage,
		},
		{
			name:   "unknown command is refused",
			args:   []string{"hlep", "--config", "x"},
			code:   2,
			stderr: "tailgate: unexpected argument hlep\nRun 'tailgate --help' for usage.\n",
		},
		{
			name:   "enroll without a login is refused",
			args:   []string{"enroll", "--config", "x"},
			code:   2,
			stderr: "tailgate enroll: expected \"<login>\"\nRun 'tailgate enroll --help' for usage.\n",
		},
		{
			name:   "command after the flags is refused",
			args:   []string{"--config", "x", "help"},
			code:   2,
			stderr: "tailgate: unexpected argument help\nRun 'tailgate --help' for usage.\n",
		},
		{
			name:   "single-dash long flag names the two-dash spelling",
			args:   []string{"-config", "x"},
			code:   2,
			stderr: "tailgate: -config takes two dashes: --config\nRun 'tailgate --help' for usage.\n",
		},
		{
			name:   "single-dash subcommand flag names the two-dash spelling",
			args:   []string{"enroll", "-replace=true", "you@example.com"},
			code:   2,
			stderr: "tailgate: -replace=true takes two dashes: --replace=true\nRun 'tailgate --help' for usage.\n",
		},
		{
			name:   "arguments after -- are not checked for dashes",
			args:   []string{"enroll", "--config", "/nonexistent", "--", "-config"},
			code:   1,
			stderr: "tailgate enroll: load config /nonexistent: open /nonexistent: no such file or directory\n",
		},
		{
			name:   "flags follow the positional argument",
			args:   []string{"enroll", "you@example.com", "--replace", "-c", "/nonexistent"},
			code:   1,
			stderr: "tailgate enroll: load config /nonexistent: open /nonexistent: no such file or directory\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit code = %d, want %d\nstderr:\n%s", code, tc.code, stderr.String())
			}
			if diff := cmp.Diff(tc.stdout, stdout.String()); diff != "" {
				t.Errorf("stdout differs:\n%s", diff)
			}
			if diff := cmp.Diff(tc.stderr, stderr.String()); diff != "" {
				t.Errorf("stderr differs:\n%s", diff)
			}
		})
	}
}
