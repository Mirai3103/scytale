package postgres

import (
	"fmt"
	"strconv"
	"strings"
)

// Release identifies a scytale-server build for schema compatibility checks.
//
// A released build is MAJOR.MINOR.PATCH (an optional leading "v" is accepted)
// and is ordered numerically. A development build — the zero Release, or the
// build version "dev" or "unreleased" — has no released identity and counts as
// the newest release, so it may use any schema. Newer migrations must still be
// refused by matching the embedded migration set, not by release ordering.
type Release struct {
	major, minor, patch int
	released            bool
}

// DevelopmentRelease is the identity of a source or unreleased build. It
// counts as the newest release.
func DevelopmentRelease() Release {
	return Release{}
}

// ParseRelease parses a build version. Empty, "dev" and "unreleased" mean a
// development build; anything else must be MAJOR.MINOR.PATCH with an optional
// leading "v".
func ParseRelease(raw string) (Release, error) {
	value := strings.TrimSpace(raw)
	switch strings.ToLower(value) {
	case "", "dev", "unreleased":
		return DevelopmentRelease(), nil
	}
	value = strings.TrimPrefix(value, "v")
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return Release{}, fmt.Errorf("invalid release %q: want MAJOR.MINOR.PATCH", raw)
	}
	var numbers [3]int
	for i, part := range parts {
		if part == "" {
			return Release{}, fmt.Errorf("invalid release %q: want MAJOR.MINOR.PATCH", raw)
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return Release{}, fmt.Errorf("invalid release %q: want MAJOR.MINOR.PATCH", raw)
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return Release{}, fmt.Errorf("invalid release %q: want MAJOR.MINOR.PATCH", raw)
		}
		numbers[i] = n
	}
	return Release{major: numbers[0], minor: numbers[1], patch: numbers[2], released: true}, nil
}

// String returns the canonical release identity, or "dev" for a development
// build.
func (r Release) String() string {
	if !r.released {
		return "dev"
	}
	return fmt.Sprintf("%d.%d.%d", r.major, r.minor, r.patch)
}

// AtLeast reports whether this server release may use a schema whose oldest
// usable release is minimum. A development build counts as the newest
// release and accepts any minimum.
func (r Release) AtLeast(minimum Release) bool {
	if !r.released || !minimum.released {
		return true
	}
	if r.major != minimum.major {
		return r.major > minimum.major
	}
	if r.minor != minimum.minor {
		return r.minor > minimum.minor
	}
	return r.patch >= minimum.patch
}

// OlderThan reports whether this released version predates other. Development
// builds are never older than anything.
func (r Release) OlderThan(other Release) bool {
	if !r.released || !other.released {
		return false
	}
	if r.major != other.major {
		return r.major < other.major
	}
	if r.minor != other.minor {
		return r.minor < other.minor
	}
	return r.patch < other.patch
}
