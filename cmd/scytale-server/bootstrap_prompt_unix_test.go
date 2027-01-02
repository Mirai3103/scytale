//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"

	"github.com/creack/pty"
)

// unixPromptSession runs the bootstrap binary under a Unix pseudo-terminal.
type unixPromptSession struct {
	cmd       *exec.Cmd
	terminal  *os.File
	exitCh    chan error
	killOnce  sync.Once
	closeOnce sync.Once
}

func startPromptSession(bin string, args, env []string) (promptSession, error) {
	cmd := exec.Command(bin, args...) //nolint:gosec // test runs the binary built from this package
	cmd.Env = env
	terminal, err := pty.Start(cmd)
	if err != nil {
		return nil, err
	}
	session := &unixPromptSession{cmd: cmd, terminal: terminal, exitCh: make(chan error, 1)}
	go func() {
		session.exitCh <- session.cmd.Wait()
	}()
	return session, nil
}

func (s *unixPromptSession) Read(p []byte) (int, error) {
	return s.terminal.Read(p)
}

func (s *unixPromptSession) Write(p []byte) (int, error) {
	return s.terminal.Write(p)
}

func (s *unixPromptSession) lineEnding() string {
	return "\n"
}

func (s *unixPromptSession) wait(ctx context.Context) (int, error) {
	select {
	case err := <-s.exitCh:
		if err == nil {
			return 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 0, err
	case <-ctx.Done():
		s.kill()
		return 0, ctx.Err()
	}
}

func (s *unixPromptSession) kill() {
	s.killOnce.Do(func() {
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
	})
}

func (s *unixPromptSession) close() {
	s.closeOnce.Do(func() {
		s.kill()
		_ = s.terminal.Close()
	})
}
