package testleak_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/testleak"
)

func TestCheckerFindsIndependentlyBuiltEncodings(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	encodeURIComponent := strings.NewReplacer(
		" ", "%20",
		"/", "%2F",
		"+", "%2B",
		"=", "%3D",
	).Replace

	samples := map[string]string{
		"raw password":              markers.Password,
		"raw token":                 markers.Token,
		"raw key":                   markers.Key,
		"base64 user:password":      base64.StdEncoding.EncodeToString([]byte("user:" + markers.Password)),
		"base64 Bearer token":       base64.StdEncoding.EncodeToString([]byte("Bearer " + markers.Token)),
		"base64 URL key+trailing":   base64.RawURLEncoding.EncodeToString([]byte(markers.Key + "trailing bytes")),
		"base64 password+suffix":    base64.StdEncoding.EncodeToString([]byte(markers.Password + "and more")),
		"base64 prefix1+password":   base64.RawStdEncoding.EncodeToString([]byte("x" + markers.Password)),
		"base64 prefix2+password":   base64.StdEncoding.EncodeToString([]byte("xy" + markers.Password)),
		"url.URL path":              (&url.URL{Path: markers.Password}).String(),
		"query escape":              url.QueryEscape(markers.Password),
		"encodeURIComponent":        encodeURIComponent(markers.Password),
		"lowercase percent":         strings.ToLower(encodeURIComponent(markers.Password)),
		"double encodeURIComponent": encodeURIComponent(encodeURIComponent(markers.Password)),
	}
	for name, sample := range samples {
		if hit := checker.Find("prefix " + sample + " suffix"); hit == "" {
			t.Errorf("Find() did not detect sample %q (%s)", name, sample)
		}
	}

	jsonBody, err := json.Marshal(map[string]string{"value": markers.Token})
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	if checker.Find(string(jsonBody)) == "" {
		t.Error("Find() did not detect a marker in a JSON body")
	}
	if hit := checker.Find("a clean string"); hit != "" {
		t.Errorf("Find(clean) = %q, want empty", hit)
	}
}

func TestCheckerCheckAllAcceptsCleanText(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	checker.CheckAll(t, "probe", "clean", "also clean", "still clean")
}

func TestCheckerFindsKeyMaterialEncodings(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	for kind, raw := range map[string][]byte{"root key": markers.RootKey, "system DEK": markers.DEK} {
		samples := map[string]string{
			"raw":           string(raw),
			"hex":           hex.EncodeToString(raw),
			"hex upper":     strings.ToUpper(hex.EncodeToString(raw)),
			"base64":        base64.StdEncoding.EncodeToString(raw),
			"base64 URL":    base64.RawURLEncoding.EncodeToString(raw),
			"base64 prefix": base64.StdEncoding.EncodeToString(append([]byte("user:"), raw...)),
		}
		for name, sample := range samples {
			if hit := checker.Find("prefix " + sample + " suffix"); hit == "" {
				t.Errorf("Find() did not detect %s %s", kind, name)
			}
		}
	}
}
