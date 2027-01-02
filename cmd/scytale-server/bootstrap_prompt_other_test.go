//go:build !unix && !windows

package main

func startPromptSession(string, []string, []string) (promptSession, error) {
	return nil, errPromptUnsupported
}
