package testleak_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/Mirai3103/scytale/internal/testleak"
)

func TestCheckerFindsEveryMarkerRawAndEncoded(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	if checker.Find("a clean string") != "" {
		t.Fatalf("Find(clean) = %q, want empty", checker.Find("a clean string"))
	}
	for _, marker := range []struct{ kind, value string }{
		{"password", markers.Password},
		{"token", markers.Token},
		{"key", markers.Key},
	} {
		encodings := map[string]string{
			"raw":            marker.value,
			"base64":         base64.StdEncoding.EncodeToString([]byte(marker.value)),
			"base64 raw":     base64.RawStdEncoding.EncodeToString([]byte(marker.value)),
			"base64 URL":     base64.URLEncoding.EncodeToString([]byte(marker.value)),
			"base64 URL raw": base64.RawURLEncoding.EncodeToString([]byte(marker.value)),
			"URL query":      url.QueryEscape(marker.value),
			"URL path":       url.PathEscape(marker.value),
		}
		for name, encoded := range encodings {
			if hit := checker.Find("prefix " + encoded + " suffix"); hit == "" {
				t.Errorf("Find() did not detect %s marker encoded as %s", marker.kind, name)
			}
		}
		jsonBody, err := json.Marshal(map[string]string{"value": marker.value})
		if err != nil {
			t.Fatalf("marshal JSON: %v", err)
		}
		if checker.Find(string(jsonBody)) == "" {
			t.Errorf("Find() did not detect %s marker in a JSON body", marker.kind)
		}
	}
}

func TestCheckerCheckAllAcceptsCleanText(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	checker.CheckAll(t, "probe", "clean", "also clean", "still clean")
}
