//go:build !windows

package main

import (
	"bytes"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/Mirai3103/scytale/internal/testdb"
)

func TestBinaryBootstrapReadsPasswordFromPrompt(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	const password = "prompted bootstrap password"

	cmd := exec.Command(bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg)...) //nolint:gosec // test runs the binary built from this package
	cmd.Env = cleanEnv("SCYTALE_DATABASE_URL=" + databaseURL)
	terminal, err := pty.Start(cmd)
	if err != nil {
		t.Fatalf("start bootstrap under a pseudo-terminal: %v", err)
	}
	var (
		mu     sync.Mutex
		output bytes.Buffer
	)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 1024)
		for {
			n, err := terminal.Read(buf)
			if n > 0 {
				mu.Lock()
				output.Write(buf[:n])
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()

	prompted := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		prompted = strings.Contains(output.String(), "Password:")
		mu.Unlock()
		if prompted {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !prompted {
		_ = cmd.Process.Kill()
		<-readDone
		mu.Lock()
		seen := output.String()
		mu.Unlock()
		t.Fatalf("bootstrap did not prompt for a password; terminal output: %q", seen)
	}
	if _, err := terminal.Write([]byte(password + "\n")); err != nil {
		t.Fatalf("write password to terminal: %v", err)
	}
	waitErr := cmd.Wait()
	_ = terminal.Close()
	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal output did not close after bootstrap exited")
	}
	mu.Lock()
	terminalOutput := output.String()
	mu.Unlock()
	if waitErr != nil {
		t.Fatalf("bootstrap under a terminal error = %v; output: %s", waitErr, terminalOutput)
	}
	if strings.Contains(terminalOutput, password) {
		t.Error("terminal output echoed the password")
	}
	assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
}
