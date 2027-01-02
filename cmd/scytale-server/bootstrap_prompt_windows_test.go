//go:build windows

package main

import (
	"context"
	"strings"
	"sync"
	"syscall"

	"github.com/UserExistsError/conpty"
)

// windowsPromptSession runs the bootstrap binary under a Windows pseudo
// console.
type windowsPromptSession struct {
	terminal  *conpty.ConPty
	closeOnce sync.Once
}

func startPromptSession(bin string, args, env []string) (promptSession, error) {
	if !conpty.IsConPtyAvailable() {
		return nil, errPromptUnsupported
	}
	parts := append([]string{bin}, args...)
	quoted := make([]string, len(parts))
	for i, part := range parts {
		quoted[i] = syscall.EscapeArg(part)
	}
	terminal, err := conpty.Start(strings.Join(quoted, " "), conpty.ConPtyEnv(env))
	if err != nil {
		return nil, err
	}
	return &windowsPromptSession{terminal: terminal}, nil
}

func (s *windowsPromptSession) Read(p []byte) (int, error) {
	return s.terminal.Read(p)
}

func (s *windowsPromptSession) Write(p []byte) (int, error) {
	return s.terminal.Write(p)
}

func (s *windowsPromptSession) lineEnding() string {
	return "\r\n"
}

func (s *windowsPromptSession) wait(ctx context.Context) (int, error) {
	exitCode, err := s.terminal.Wait(ctx)
	if err != nil {
		return 0, err
	}
	return int(exitCode), nil
}

func (s *windowsPromptSession) close() {
	s.closeOnce.Do(func() {
		_ = s.terminal.Close()
	})
}
