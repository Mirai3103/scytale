//go:build windows

package main

import "golang.org/x/sys/windows"

// disableEcho turns off console echo and line input for fd and returns a
// function that restores the previous console mode. It sets the same console
// flags as term.ReadPassword, so the password prompt can be written only after
// echo is already off.
func disableEcho(fd uintptr) (func(), error) {
	handle := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, err
	}
	newMode := mode &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT)
	newMode |= windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(handle, newMode); err != nil {
		return nil, err
	}
	return func() {
		_ = windows.SetConsoleMode(handle, mode)
	}, nil
}
