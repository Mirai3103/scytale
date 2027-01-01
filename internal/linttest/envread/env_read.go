//go:build linttest

// Package envread holds a sample that the environment-read lint rule must reject.
package envread

import "os"

// SampleRead reads the environment outside internal/config.
func SampleRead() string {
	return os.Getenv("SCYTALE_SAMPLE")
}
