package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
)

// errPromptUnsupported reports that the platform has no usable pseudo-terminal
// (ConPTY before Windows 10 1809, for example), so the prompt test is skipped.
var errPromptUnsupported = errors.New("pseudo-terminal is not supported on this platform")

// promptSession is the subset of a pseudo-terminal session the interactive
// prompt tests need. Each platform starts the bootstrap binary under a real
// terminal and implements this interface.
type promptSession interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	// lineEnding is what submits a line to the platform's terminal reader.
	lineEnding() string
	// wait blocks until the process exits and returns its exit code. A
	// non-zero exit code is a result, not an error.
	wait(ctx context.Context) (int, error)
	// drainAndClose stops the terminal once the child has exited and waits for
	// the output capture goroutine to finish. Unix waits for the capture
	// before closing the PTY master so the final output is drained; Windows
	// ConPTY closes first because Read stays blocked until the pseudo console
	// closes.
	drainAndClose(t *testing.T, readDone <-chan struct{})
	// close closes the terminal and kills the child if it is still running. It
	// is idempotent and makes Read return an error.
	close()
}

// promptDrainTimeout bounds how long the prompt tests wait for terminal output
// to finish after the child exits.
const promptDrainTimeout = 5 * time.Second

// promptOutput collects terminal output while the test polls it for the
// password prompt.
type promptOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *promptOutput) write(p []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, _ = o.buf.Write(p)
}

func (o *promptOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

func (o *promptOutput) contains(substr string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Contains(o.buf.String(), substr)
}

// capturePromptOutput drains the terminal in the background until the session
// is closed or the child exits.
func capturePromptOutput(session promptSession) (*promptOutput, <-chan struct{}) {
	output := &promptOutput{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		for {
			n, err := session.Read(buf)
			if n > 0 {
				output.write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return output, done
}

// waitForPrompt waits until the command writes its password prompt. The
// command disables terminal echo before writing "Password:", so observing the
// prompt proves typed input is no longer echoed; the test never writes a
// secret before that point.
func waitForPrompt(t *testing.T, output *promptOutput, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if output.contains("Password:") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("bootstrap did not prompt for a password; terminal output: %q", output.String())
}

func TestBinaryBootstrapReadsPasswordFromPrompt(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	password := markers.Password

	session, err := startPromptSession(bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv("SCYTALE_DATABASE_URL="+databaseURL))
	if errors.Is(err, errPromptUnsupported) {
		t.Skip("pseudo-terminal is not available on this platform")
	}
	if err != nil {
		t.Fatalf("start bootstrap under a pseudo-terminal: %v", err)
	}
	t.Cleanup(session.close)

	output, readDone := capturePromptOutput(session)
	waitForPrompt(t, output, 10*time.Second)
	if _, err := session.Write([]byte(password + session.lineEnding())); err != nil {
		t.Fatalf("write password to terminal: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exitCode, waitErr := session.wait(waitCtx)
	session.drainAndClose(t, readDone)
	terminalOutput := output.String()
	if waitErr != nil || exitCode != 0 {
		t.Fatalf("bootstrap under a terminal exit = %d, error = %v; output: %s", exitCode, waitErr, terminalOutput)
	}
	if strings.Contains(terminalOutput, password) {
		t.Error("terminal output echoed the password")
	}
	checker.Check(t, "terminal output", terminalOutput)
	assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
}

func TestBinaryBootstrapDoesNotPromptOnOldSchema(t *testing.T) {
	bin := buildServer(t)
	databaseURL := databaseAtVersionFive(t)

	session, err := startPromptSession(bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv("SCYTALE_DATABASE_URL="+databaseURL))
	if errors.Is(err, errPromptUnsupported) {
		t.Skip("pseudo-terminal is not available on this platform")
	}
	if err != nil {
		t.Fatalf("start bootstrap under a pseudo-terminal: %v", err)
	}
	t.Cleanup(session.close)

	output, readDone := capturePromptOutput(session)
	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exitCode, waitErr := session.wait(waitCtx)
	session.drainAndClose(t, readDone)
	terminalOutput := output.String()
	if waitErr != nil {
		t.Fatalf("bootstrap under a terminal error = %v; output: %s", waitErr, terminalOutput)
	}
	if exitCode != 1 {
		t.Fatalf("bootstrap on an old schema exit = %d, want 1; output: %s", exitCode, terminalOutput)
	}
	if strings.Contains(terminalOutput, "Password:") {
		t.Errorf("bootstrap prompted for a password on an old schema; output: %s", terminalOutput)
	}
	for _, want := range []string{"migrate", "start the server"} {
		if !strings.Contains(terminalOutput, want) {
			t.Errorf("terminal output %q does not tell the operator to %s", terminalOutput, want)
		}
	}
}
