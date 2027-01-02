package postgres_test

import (
	"testing"

	"github.com/Mirai3103/scytale/internal/postgres"
)

func TestParseRelease(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{"empty", "", "dev", false},
		{"dev", "dev", "dev", false},
		{"unreleased", "unreleased", "dev", false},
		{"plain", "1.2.3", "1.2.3", false},
		{"v prefix", "v0.1.0", "0.1.0", false},
		{"surrounding spaces", " 0.1.0 ", "0.1.0", false},
		{"missing patch", "1.2", "", true},
		{"extra part", "1.2.3.4", "", true},
		{"non numeric", "1.2.x", "", true},
		{"negative", "-1.2.3", "", true},
		{"prerelease", "1.2.3-rc1", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			release, err := postgres.ParseRelease(tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseRelease(%q) error = %v, wantErr %v", tc.raw, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if release.String() != tc.want {
				t.Errorf("String() = %q, want %q", release.String(), tc.want)
			}
			if !release.AtLeast(release) {
				t.Errorf("%s.AtLeast(%s) = false, want true", release, release)
			}
		})
	}
}

func TestReleaseAtLeastOrdersNumerically(t *testing.T) {
	tests := []struct {
		server  string
		minimum string
		want    bool
	}{
		{"0.0.9", "0.1.0", false},
		{"0.1.0", "0.1.0", true},
		{"0.1.1", "0.1.0", true},
		{"0.2.0", "0.1.9", true},
		{"0.10.0", "0.9.0", true},
		{"1.0.0", "0.99.99", true},
		{"2.0.0", "10.0.0", false},
		{"0.9.9", "0.10.0", false},
	}
	for _, tc := range tests {
		server, err := postgres.ParseRelease(tc.server)
		if err != nil {
			t.Fatalf("ParseRelease(%q): %v", tc.server, err)
		}
		minimum, err := postgres.ParseRelease(tc.minimum)
		if err != nil {
			t.Fatalf("ParseRelease(%q): %v", tc.minimum, err)
		}
		if got := server.AtLeast(minimum); got != tc.want {
			t.Errorf("%s.AtLeast(%s) = %v, want %v", tc.server, tc.minimum, got, tc.want)
		}
	}
}

func TestDevelopmentReleaseCountsAsNewest(t *testing.T) {
	dev, err := postgres.ParseRelease("dev")
	if err != nil {
		t.Fatal(err)
	}
	minimum, err := postgres.ParseRelease("99.0.0")
	if err != nil {
		t.Fatal(err)
	}
	releases := map[string]postgres.Release{
		"zero value":  {},
		"parsed dev":  dev,
		"constructor": postgres.DevelopmentRelease(),
	}
	for name, release := range releases {
		if release.String() != "dev" {
			t.Errorf("%s String() = %q, want dev", name, release.String())
		}
		if !release.AtLeast(minimum) {
			t.Errorf("%s.AtLeast(99.0.0) = false, want true", name)
		}
		if release.OlderThan(minimum) {
			t.Errorf("%s.OlderThan(99.0.0) = true, want false", name)
		}
	}
}
