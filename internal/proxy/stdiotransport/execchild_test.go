package stdiotransport

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/bendrucker/tailgate/internal/auth"
)

func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// collectMessages runs scanMessages over r and returns everything it framed
// along with the error that ended the stream.
func collectMessages(t *testing.T, r io.Reader) ([]string, error) {
	t.Helper()
	out := make(chan []byte)
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(out)
		err = scanMessages(r, out)
	}()

	var lines []string
	for line := range out {
		lines = append(lines, string(line))
	}
	<-done
	return lines, err
}

func TestScanMessages(t *testing.T) {
	// One token past the framing limit, which is what a child emitting an
	// unbounded result leaves on the pipe.
	oversized := strings.Repeat("x", maxLineBytes+1)

	for _, tc := range []struct {
		name     string
		output   string
		expected []string
		err      error
	}{
		{
			name:     "each line is one message",
			output:   "{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n",
			expected: []string{`{"id":1}`, `{"id":2}`, `{"id":3}`},
		},
		{
			// A child that exits without a trailing newline has still said
			// something whole.
			name:     "a final line without a newline is a message",
			output:   "{\"id\":1}\n{\"id\":2}",
			expected: []string{`{"id":1}`, `{"id":2}`},
		},
		{
			name:   "no output frames nothing",
			output: "",
		},
		{
			// Nothing after the oversized line can be trusted to be a whole
			// message, so the stream ends where the framing did.
			name:   "output past the framing limit ends the stream",
			output: oversized + "\n{\"id\":1}\n",
			err:    bufio.ErrTooLong,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, err := collectMessages(t, strings.NewReader(tc.output))
			if !errors.Is(err, tc.err) {
				t.Fatalf("expected %v, got %v", tc.err, err)
			}
			if len(lines) != len(tc.expected) {
				t.Fatalf("expected %d messages, got %d: %q", len(tc.expected), len(lines), lines)
			}
			for i, line := range lines {
				if line != tc.expected[i] {
					t.Errorf("message %d = %q, want %q", i, line, tc.expected[i])
				}
			}
		})
	}
}

// TestLogLinesBoundsALoggedLine covers the child that floods its stderr. What
// it writes there is its own choice and sometimes its caller's, so a line
// reaches the log cut to a size someone would read. The remainder is still
// read away: a pipe no one drains stops the child on its next write with the
// session otherwise healthy.
func TestLogLinesBoundsALoggedLine(t *testing.T) {
	long := strings.Repeat("x", maxLineBytes+1)
	exact := strings.Repeat("y", maxStderrLineBytes)
	stderr := strings.NewReader("first\r\n" + long + "\n\n" + exact + "\nand more\nunterminated")
	logs := &syncBuffer{}

	logLines(stderr, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	if stderr.Len() != 0 {
		t.Errorf("logLines left %d bytes for the child to block on", stderr.Len())
	}
	type record struct {
		Line      string `json:"line"`
		Truncated bool   `json:"truncated"`
	}
	var got []record
	for line := range strings.Lines(logs.String()) {
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("decode log record %q: %v", line, err)
		}
		got = append(got, r)
	}
	want := []record{
		{Line: "first"},
		{Line: long[:maxStderrLineBytes], Truncated: true},
		{Line: ""},
		{Line: exact},
		{Line: "and more"},
		{Line: "unterminated"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("logged stderr lines (-want +got):\n%s", diff)
	}
}

// TestExecConfigEnviron covers what a child inherits. Every name tsnet or
// tailgate reads is scrubbed, a child under its own uid inherits an allowlist
// instead, and the upstream's own entries land last, which is both how an
// operator adds one and how they override an inherited one.
func TestExecConfigEnviron(t *testing.T) {
	tailnetCredentials := []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TS_CONTROL_URL"}
	for _, name := range tailnetCredentials {
		t.Setenv(name, "parent-"+name)
	}
	t.Setenv("TAILGATE_TSNET_DEBUG", "1")
	t.Setenv(UserIDEnv, "parent")
	t.Setenv(SubjectEnv, "parent")
	t.Setenv(EmailEnv, "parent")
	t.Setenv("STDIO_TEST_HOME", "/parent")
	t.Setenv("STDIO_TEST_SECRET", "parent-secret")
	t.Setenv("PATH", "/parent/bin")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("LC_ALL", "C")
	t.Setenv("TZ", "UTC")
	t.Setenv("TMPDIR", "/parent/tmp")

	caller := auth.Identity{Subject: "12345", Email: "person@example.com"}
	scrubbed := append([]string{"TAILGATE_TSNET_DEBUG", UserIDEnv, SubjectEnv, EmailEnv}, tailnetCredentials...)
	allowlisted := map[string]string{
		"PATH":   "/parent/bin",
		"LANG":   "en_US.UTF-8",
		"LC_ALL": "C",
		"TZ":     "UTC",
		"TMPDIR": "/parent/tmp",
	}

	for _, tc := range []struct {
		name     string
		uid      int
		env      []string
		userID   bool
		identity bool
		expected map[string]string
		absent   []string
	}{
		{
			name:     "every tailnet and tailgate variable is scrubbed",
			expected: map[string]string{"STDIO_TEST_HOME": "/parent", "STDIO_TEST_SECRET": "parent-secret", "PATH": "/parent/bin"},
			absent:   scrubbed,
		},
		{
			name:     "the upstream's own entries are added",
			env:      []string{"STDIO_TEST_TOKEN=upstream"},
			expected: map[string]string{"STDIO_TEST_TOKEN": "upstream", "STDIO_TEST_HOME": "/parent"},
		},
		{
			name:     "an upstream entry overrides the inherited one",
			env:      []string{"STDIO_TEST_HOME=/child"},
			expected: map[string]string{"STDIO_TEST_HOME": "/child"},
		},
		{
			// The scrub is not a boundary: an operator naming the key is
			// deliberately handing the child a value.
			name:     "an upstream may name the auth key itself",
			env:      []string{"TS_AUTHKEY=tskey-upstream"},
			expected: map[string]string{"TS_AUTHKEY": "tskey-upstream"},
			absent:   []string{"TS_AUTH_KEY"},
		},
		{
			name:     "a child under its own uid inherits only the allowlist",
			uid:      1234,
			expected: allowlisted,
			absent:   append([]string{"STDIO_TEST_HOME", "STDIO_TEST_SECRET", "HOME"}, scrubbed...),
		},
		{
			// A child under its own uid names its own HOME here, since
			// tailgate's is neither inherited nor writable to it.
			name:     "a child under its own uid still gets the upstream's entries",
			uid:      1234,
			env:      []string{"HOME=/child", "PATH=/child/bin", "TS_AUTHKEY=tskey-upstream"},
			expected: map[string]string{"HOME": "/child", "PATH": "/child/bin", "TS_AUTHKEY": "tskey-upstream", "TZ": "UTC"},
			absent:   []string{"STDIO_TEST_SECRET", "TS_CLIENT_SECRET"},
		},
		{
			name:     "the user ID alone withholds the subject and email",
			userID:   true,
			expected: map[string]string{UserIDEnv: caller.UserID()},
			absent:   []string{SubjectEnv, EmailEnv},
		},
		{
			name:     "the identity alone withholds the user ID",
			identity: true,
			expected: map[string]string{SubjectEnv: "12345", EmailEnv: "person@example.com"},
			absent:   []string{UserIDEnv},
		},
		{
			name:     "a child under its own uid gets both",
			uid:      1234,
			userID:   true,
			identity: true,
			expected: map[string]string{UserIDEnv: caller.UserID(), SubjectEnv: "12345", EmailEnv: "person@example.com"},
		},
		{
			name:     "an upstream entry cannot replace the caller's",
			env:      []string{"TAILGATE_USER_ID=forged", "TAILGATE_SUBJECT=forged", "TAILGATE_EMAIL=forged"},
			userID:   true,
			identity: true,
			expected: map[string]string{UserIDEnv: caller.UserID(), SubjectEnv: "12345", EmailEnv: "person@example.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := execConfig{Env: tc.env, UID: tc.uid, GID: tc.uid, ForwardUserID: tc.userID, ForwardIdentity: tc.identity}.environ(caller)
			for name, expected := range tc.expected {
				value, ok := lastValue(env, name)
				if !ok {
					t.Errorf("%s is absent from the child's environment", name)
					continue
				}
				if value != expected {
					t.Errorf("%s = %q, want %q", name, value, expected)
				}
			}
			for _, name := range tc.absent {
				if value, ok := lastValue(env, name); ok {
					t.Errorf("%s reached the child as %q", name, value)
				}
			}
		})
	}
}

// lastValue reads a name out of an environment the way os/exec does, keeping
// the last occurrence.
func lastValue(env []string, name string) (string, bool) {
	value, found := "", false
	for _, entry := range env {
		if key, rest, ok := strings.Cut(entry, "="); ok && key == name {
			value, found = rest, true
		}
	}
	return value, found
}

// TestExecConfigStartError covers the cause a configured uid makes likely and
// the error text does not. An upstream configured for containment that tailgate
// cannot start is unavailable, and an operator reading the log needs the reason
// named.
func TestExecConfigStartError(t *testing.T) {
	failure := errors.New("fork/exec: operation not permitted")

	for _, tc := range []struct {
		name     string
		cfg      execConfig
		contains []string
	}{
		{
			name: "an uncontained child reports the error itself",
			cfg:  execConfig{},
		},
		{
			name:     "a contained child names the privilege it needed",
			cfg:      execConfig{UID: 1, GID: 2},
			contains: []string{"uid 1 gid 2", "privilege"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.startError(failure)
			if !errors.Is(err, failure) {
				t.Fatalf("the underlying failure was lost: %v", err)
			}
			for _, text := range tc.contains {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("error = %q, want it to name %q", err, text)
				}
			}
			if len(tc.contains) == 0 && !errors.Is(err, failure) {
				t.Errorf("error = %q, want the failure unchanged", err)
			}
		})
	}
}

// TestExecConfigGrace covers the default a zero Grace takes, since an upstream
// configured without one must still bound how long a child that ignores its
// stdin closing goes on running.
func TestExecConfigGrace(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cfg      execConfig
		expected time.Duration
	}{
		{
			name:     "an unconfigured grace takes the default",
			cfg:      execConfig{},
			expected: DefaultShutdownGrace,
		},
		{
			name:     "a configured grace is kept",
			cfg:      execConfig{Grace: time.Nanosecond},
			expected: time.Nanosecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if grace := tc.cfg.grace(); grace != tc.expected {
				t.Errorf("grace = %v, want %v", grace, tc.expected)
			}
		})
	}
}
