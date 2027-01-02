//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !zos && !windows

package main

import "errors"

// disableEcho is unsupported on this platform; terminal prompts never reach it
// because term.IsTerminal reports false there.
func disableEcho(uintptr) (func(), error) {
	return nil, errors.New("terminal echo control is not supported on this platform")
}
