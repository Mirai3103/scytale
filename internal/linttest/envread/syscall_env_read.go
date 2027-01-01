//go:build linttest

package envread

import "syscall"

// SampleSyscallEnviron reads the environment through syscall outside internal/config.
func SampleSyscallEnviron() []string {
	return syscall.Environ()
}
