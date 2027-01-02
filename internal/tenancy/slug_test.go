package tenancy_test

import (
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/tenancy"
)

func TestDeriveSlug(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{name: "Acme", want: "acme"},
		{name: "Acme Corp", want: "acme-corp"},
		{name: "  Acme   Corp  ", want: "acme-corp"},
		{name: "Acme--Corp", want: "acme-corp"},
		{name: "Acme & Co.", want: "acme-co"},
		{name: "Café Team", want: "caf-team"},
		{name: "Project 123", want: "project-123"},
		{name: "ACME", want: "acme"},
		{name: "日本", want: "organization"},
		{name: "", want: "organization"},
		{name: "---", want: "organization"},
		{name: "_", want: "organization"},
		{name: "a", want: "organization"},
		{name: "ab", want: "ab"},
		{name: "a-1", want: "a-1"},
		{name: "A1", want: "a1"},
		{name: "x" + strings.Repeat("y", 70), want: "x" + strings.Repeat("y", 63)},
		{name: strings.Repeat("a", 63) + "-b", want: strings.Repeat("a", 63)},
		{name: "trailing-", want: "trailing"},
		{name: "-leading", want: "leading"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tenancy.DeriveSlug(tc.name)
			if got != tc.want {
				t.Fatalf("DeriveSlug(%q) = %q, want %q", tc.name, got, tc.want)
			}
			if len(got) < 2 || len(got) > 64 {
				t.Errorf("DeriveSlug(%q) = %q, length %d outside 2-64", tc.name, got, len(got))
			}
			if strings.HasPrefix(got, "-") || strings.HasSuffix(got, "-") || strings.Contains(got, "--") {
				t.Errorf("DeriveSlug(%q) = %q, want no leading, trailing or consecutive hyphens", tc.name, got)
			}
			for _, r := range got {
				if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
					t.Errorf("DeriveSlug(%q) = %q contains invalid character %q", tc.name, got, r)
				}
			}
		})
	}
}
