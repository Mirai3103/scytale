//go:build windows

package main

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/UserExistsError/conpty"

	"github.com/Mirai3103/scytale/internal/testdb"
)

func TestBinaryBootstrapReadsPasswordFromPrompt(t *testing.T) {
	if !conpty.IsConPtyAvailable() {
		t.Skip("ConPTY is not available on this Windows version")
	}
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	const password = "prompted bootstrap password"

	parts := append([]string{bin}, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg)...)
	quoted := make([]string, len(parts))
	for i, part := range parts {
		quoted[i] = syscall.EscapeArg(part)
	}
	terminal, err := conpty.Start(strings.Join(quoted, " "), conpty.ConPtyEnv(cleanEnv("SCYTALE_DATABASE_URL="+databaseURL)))
	if err != nil {
		t.Fatalf("start bootstrap under ConPTY: %v", err)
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
		_ = terminal.Close()
		mu.Lock()
		seen := output.String()
		mu.Unlock()
		t.Fatalf("bootstrap did not prompt for a password; terminal output: %q", seen)
	}
	if _, err := terminal.Write([]byte(password + "\r\n")); err != nil {
		t.Fatalf("write password to terminal: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exitCode, waitErr := terminal.Wait(ctx)
	_ = terminal.Close()
	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal output did not close after bootstrap exited")
	}
	mu.Lock()
	terminalOutput := output.String()
	mu.Unlock()
	if waitErr != nil || exitCode != 0 {
		t.Fatalf("bootstrap under a terminal exit = %d, error = %v; output: %s", exitCode, waitErr, terminalOutput)
	}
	if strings.Contains(terminalOutput, password) {
		t.Error("terminal output echoed the password")
	}
	assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
}
