package stdiotransport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bendrucker/tailgate/internal/auth"
	"github.com/bendrucker/tailgate/internal/proxy"
)

// DefaultShutdownGrace is how long a child has to exit after its stdin closes
// before its process group is killed.
const DefaultShutdownGrace = 2 * time.Second

// maxLineBytes bounds one JSON-RPC message read from the child. A longer
// line ends the child's session, keeping an unbounded line from growing
// tailgate's heap.
const maxLineBytes = 4 << 20

// maxStderrLineBytes bounds how much of one stderr line reaches the log. The
// child chooses what it writes there, and at times so does whoever is calling
// it, so a line is a diagnostic to read rather than a payload to keep.
const maxStderrLineBytes = 4 << 10

// errStdinBlocked reports a child that is alive but has stopped reading its
// stdin, so the pipe buffer filled and the write hit its deadline. It ends the
// session: the child cannot serve anything later either, and the framing of
// whatever partially reached it is already broken.
var errStdinBlocked = fmt.Errorf("%w: stdio child stopped reading stdin", proxy.ErrUpstreamTimeout)

// Variables stating who a child's caller is. No child inherits their prefix
// from tailgate's own environment.
const (
	UserIDEnv  = "TAILGATE_USER_ID"
	SubjectEnv = "TAILGATE_SUBJECT"
	EmailEnv   = "TAILGATE_EMAIL"
)

type execConfig struct {
	Command string
	Args    []string
	// Env entries ("KEY=VALUE") are appended to what the child inherits of
	// tailgate's own environment.
	Env []string
	Dir string
	UID int
	GID int
	// ForwardUserID and ForwardIdentity add the caller's variables to Env.
	ForwardUserID   bool
	ForwardIdentity bool
	// Grace overrides DefaultShutdownGrace.
	Grace time.Duration
}

// startExec is the constructor every configured stdio upstream gets.
func startExec(cfg execConfig) StartChild {
	return cfg.start
}

// execChild is a Child served by a process of its own.
type execChild struct {
	cmd *exec.Cmd
	// stdin is the write end of a pipe this package creates itself, because only
	// an *os.File exposes the write deadline that bounds Send.
	stdin  *os.File
	grace  time.Duration
	logger *slog.Logger

	messages chan []byte
	// err is written before messages closes, so a receiver that has seen the
	// close sees the error that ended the stream.
	err error
	// pipes counts the readers that must reach EOF before cmd.Wait runs, or
	// Wait closes the pipes out from under them.
	pipes  sync.WaitGroup
	exited chan struct{}

	writeMu sync.Mutex
	endOnce sync.Once

	// killMu guards reaped, which records that cmd.Wait has collected the
	// child. Signaling is unsafe from that moment: the kill path targets the
	// process group by raw pid, and the pid is free for the OS to hand to an
	// unrelated process.
	killMu sync.Mutex
	reaped bool
}

func (cfg execConfig) start(caller auth.Identity, logger *slog.Logger) (_ Child, err error) {
	cmd := exec.Command(cfg.Command, cfg.Args...) //nolint:gosec,noctx // The command comes from the operator's config, and the reaper rather than a context ends the child.
	cmd.Dir = cfg.Dir
	cmd.Env = cfg.environ(caller)
	isolateProcessGroup(cmd)
	if cfg.UID != 0 {
		if err := runAs(cmd, cfg.UID, cfg.GID); err != nil {
			return nil, err
		}
	}

	// Both ends of all three pipes are this function's to close. os/exec closes
	// the ends it holds from Start, so a return before Start leaves them open,
	// and an upstream that fails this far in fails the same way on every
	// request until the descriptors run out.
	stdinRead, stdin, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdin = stdinRead
	defer closePipe(stdinRead, stdin, &err)

	stdout, childStdout, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = childStdout
	defer closePipe(childStdout, stdout, &err)

	stderr, childStderr, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = childStderr
	defer closePipe(childStderr, stderr, &err)

	if err := cmd.Start(); err != nil {
		return nil, cfg.startError(err)
	}

	c := &execChild{
		cmd:      cmd,
		stdin:    stdin,
		grace:    cfg.grace(),
		logger:   logger,
		messages: make(chan []byte),
		exited:   make(chan struct{}),
	}
	c.pipes.Add(2)
	go func() {
		defer c.pipes.Done()
		defer stdout.Close()
		defer close(c.messages)
		c.err = scanMessages(stdout, c.messages)
	}()
	go func() {
		defer c.pipes.Done()
		defer stderr.Close()
		logLines(stderr, logger)
	}()
	return c, nil
}

// closePipe retires the ends of one pipe that start is done with. The child's
// end always goes: once it holds a descriptor of its own, the parent's copy
// only keeps the reader from ever seeing EOF. The end this side keeps goes only
// when start failed, since nothing will read it.
func closePipe(child *os.File, parent *os.File, err *error) {
	child.Close()
	if *err != nil {
		parent.Close()
	}
}

func (cfg execConfig) grace() time.Duration {
	if cfg.Grace <= 0 {
		return DefaultShutdownGrace
	}
	return cfg.Grace
}

// startError names the cause a configured uid makes likely and the error text
// does not: changing a child's uid is privileged, and a tailgate that does not
// hold that privilege can never start this upstream. The upstream is
// unavailable rather than uncontained, since nothing falls back to tailgate's
// own uid.
func (cfg execConfig) startError(err error) error {
	if cfg.UID == 0 {
		return err
	}
	return fmt.Errorf("start as uid %d gid %d, which requires privilege tailgate may not hold: %w", cfg.UID, cfg.GID, err)
}

// scanMessages splits the child's output into messages and sends each on out.
// It returns nil at EOF and the scan error otherwise.
func scanMessages(stdout io.Reader, out chan<- []byte) error {
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	for scanner.Scan() {
		// Scanner reuses its buffer, so what goes out must be a copy.
		out <- append([]byte(nil), scanner.Bytes()...)
	}
	return scanner.Err()
}

// logLines logs the child's stderr a line at a time, keeping the first
// maxStderrLineBytes of each. The rest of a longer line is read and dropped: a
// pipe no one drains stops the child on its next write with the session
// otherwise healthy.
func logLines(stderr io.Reader, logger *slog.Logger) {
	reader := bufio.NewReaderSize(stderr, maxStderrLineBytes)
	for {
		chunk, err := reader.ReadSlice('\n')
		// ReadSlice lends its buffer until the next read, so the line is
		// copied out before the remainder is read away.
		line := string(bytes.TrimRight(chunk, "\r\n"))
		truncated := false
		for errors.Is(err, bufio.ErrBufferFull) {
			var rest []byte
			rest, err = reader.ReadSlice('\n')
			truncated = truncated || len(bytes.TrimRight(rest, "\r\n")) > 0
		}
		switch {
		case truncated:
			logger.Debug("stdio child stderr", "line", line, "truncated", true)
		case err == nil || line != "":
			logger.Debug("stdio child stderr", "line", line)
		}
		if err != nil {
			return
		}
	}
}

func (c *execChild) Messages() <-chan []byte { return c.messages }

func (c *execChild) Err() error { return c.err }

func (c *execChild) Pid() int {
	if c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

// Send writes to a pipe whose buffer a child that stopped reading has filled.
// An unbounded write there would hold the request, the caller's cap slot, and
// shutdown behind a process that is never coming back.
func (c *execChild) Send(line []byte, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.stdin.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("%w: bound write to stdio child: %w", proxy.ErrUpstreamUnavailable, err)
	}
	if _, err := c.stdin.Write(append(line, '\n')); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return errStdinBlocked
		}
		return fmt.Errorf("%w: write to stdio child: %w", proxy.ErrUpstreamUnavailable, err)
	}
	return nil
}

// Wait reaps the child once both its pipes have reached EOF.
//
// The process group is killed first. A leader that exits on its own, as a
// well-behaved one does when its stdin closes, may leave behind a process that
// pointed its descriptors elsewhere: nothing holds the pipes open for it, and
// once the leader is collected nothing may signal the group either. Between
// the two the leader is at most a zombie, which still reserves the group's id
// and which the signal cannot touch, so its exit status is reported as it left
// it. A leader still running with both pipes closed can say nothing further
// and goes with the group.
func (c *execChild) Wait() error {
	c.pipes.Wait()
	c.killGroup()
	err := c.cmd.Wait()
	// The pid is the OS's to hand out again the moment Wait returns, so it is
	// retired as a signal target before anything that can block, and before
	// anything waiting on the exit can act on it: a grace timer firing in that
	// window would signal a process group that is no longer the child's.
	c.markReaped()
	close(c.exited)
	return err
}

func (c *execChild) Terminate() {
	c.endOnce.Do(func() {
		go func() {
			_ = c.stdin.Close()
			select {
			case <-c.exited:
			case <-time.After(c.grace):
				c.logger.Warn("stdio child ignored stdin close, killing process group")
				c.killGroup()
			}
		}()
	})
}

func (c *execChild) Kill() {
	c.endOnce.Do(func() {})
	_ = c.stdin.Close()
	c.killGroup()
}

// killGroup signals the child's process group unless the child has already
// been reaped, since its pid may since belong to something else. killMu is
// held across the check and the signal so no window opens between them.
func (c *execChild) killGroup() {
	c.killMu.Lock()
	defer c.killMu.Unlock()
	if c.reaped {
		return
	}
	killProcessGroup(c.cmd.Process)
}

func (c *execChild) markReaped() {
	c.killMu.Lock()
	defer c.killMu.Unlock()
	c.reaped = true
}

// scrubbedPrefixes name the variables no child inherits. tsnet reads its
// tailnet credentials from TS_ names: the auth key under two spellings, and the
// OAuth client secret and identity token that mint auth keys. Those keep
// working wherever they are carried, since a credential that can join nodes to
// the tailnet outlives the host it leaked from. The prefix goes rather than a
// list of names, so a variable a later tsnet reads is scrubbed before anyone
// learns it exists, and tailgate's own TAILGATE_ names go the same way.
var scrubbedPrefixes = []string{"TS_", "TAILGATE_"}

// containedNames and containedPrefixes are all a child under its own uid
// inherits: enough to find its interpreter, its locale, and its clock.
var (
	containedNames    = []string{"PATH", "LANG", "TZ", "TMPDIR"}
	containedPrefixes = []string{"LC_"}
)

// environ is what the child starts with: some of tailgate's environment, the
// upstream's additions, then whatever the upstream is told about its caller.
//
// A child at tailgate's uid inherits everything but the scrubbed names, so it
// gets PATH and HOME without every upstream restating them. That scrub is a
// denylist and no boundary: such a child reads the node state directory and
// the config file whatever the environment says.
//
// A configured uid is the operator asking for containment, and there the
// environment is the one thing of tailgate's the child would still be handed.
// It inherits an allowlist instead, which carries no credential tailgate's
// own environment happens to hold for some other purpose.
//
// An upstream's own Env comes after the inherited entries, which is also how it overrides an
// inherited value: os/exec keeps the last occurrence of each name. An upstream
// under its own uid names its HOME that way, and an operator who names a
// scrubbed variable there is deliberately handing the child a value. The
// caller's variables come after Env, so an entry there cannot replace them.
func (cfg execConfig) environ(caller auth.Identity) []string {
	inherits := inheritedUncontained
	if cfg.UID != 0 {
		inherits = inheritedContained
	}
	parent := os.Environ()
	env := make([]string, 0, len(parent)+len(cfg.Env))
	for _, entry := range parent {
		if name, _, ok := strings.Cut(entry, "="); ok && inherits(name) {
			env = append(env, entry)
		}
	}
	env = append(env, cfg.Env...)
	if cfg.ForwardUserID {
		env = append(env, UserIDEnv+"="+caller.UserID())
	}
	if cfg.ForwardIdentity {
		env = append(env, SubjectEnv+"="+caller.Subject, EmailEnv+"="+caller.Email)
	}
	return env
}

func inheritedUncontained(name string) bool {
	return !hasAnyPrefix(name, scrubbedPrefixes)
}

func inheritedContained(name string) bool {
	return slices.Contains(containedNames, name) || hasAnyPrefix(name, containedPrefixes)
}

func hasAnyPrefix(name string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

var _ Child = (*execChild)(nil)
