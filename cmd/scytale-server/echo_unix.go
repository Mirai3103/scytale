//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

package main

import "golang.org/x/sys/unix"

// disableEcho turns off terminal echo for fd and returns a function that
// restores the previous terminal state. It sets the same line-input flags as
// term.ReadPassword, so the password prompt can be written only after echo is
// already off.
func disableEcho(fd uintptr) (func(), error) {
	termios, err := unix.IoctlGetTermios(int(fd), ioctlReadTermios)
	if err != nil {
		return nil, err
	}
	newState := *termios
	newState.Lflag &^= unix.ECHO
	newState.Lflag |= unix.ICANON | unix.ISIG
	newState.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(int(fd), ioctlWriteTermios, &newState); err != nil {
		return nil, err
	}
	return func() {
		_ = unix.IoctlSetTermios(int(fd), ioctlWriteTermios, termios)
	}, nil
}
