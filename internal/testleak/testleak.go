// Package testleak plants unique secret markers in tests and checks that they
// never appear where they must not: logs, error bodies, URLs, and later Audit
// Event rows.
//
// Markers are random per test, so a leak check cannot pass because of a
// coincidence with fixed fixture data.
package testleak

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

// Markers are the secret values one test plants as a password, a token and a
// key. Each is unique to the test that created it.
type Markers struct {
	Password string
	Token    string
	Key      string
}

// NewMarkers returns freshly randomized markers. The password contains
// characters that change under URL escaping, so URL-encoded leak checks are
// exercised as well.
func NewMarkers(t *testing.T) Markers {
	t.Helper()
	return Markers{
		Password: "pw-" + randomHex(t, 12) + " /+=",
		Token:    "tok-" + randomHex(t, 16),
		Key:      "key-" + randomHex(t, 16),
	}
}

// labeled returns each marker with the name used in failure messages.
func (m Markers) labeled() []struct{ kind, value string } {
	return []struct{ kind, value string }{
		{"password", m.Password},
		{"token", m.Token},
		{"key", m.Key},
	}
}

// Checker finds planted markers in arbitrary text. It accepts the full
// Markers set so future checks (for example Audit Event rows) can scan the
// same forms without changing the detection rules.
type Checker struct {
	forms []form
}

type form struct {
	kind     string
	encoding string
	text     string
}

// NewChecker builds a Checker for markers.
func NewChecker(markers Markers) *Checker {
	var checker Checker
	for _, marker := range markers.labeled() {
		checker.add(marker.kind, "raw", marker.value)
		for _, encoding := range []struct {
			name   string
			encode func([]byte) string
		}{
			{"base64", base64.StdEncoding.EncodeToString},
			{"base64 raw", base64.RawStdEncoding.EncodeToString},
			{"base64 URL", base64.URLEncoding.EncodeToString},
			{"base64 URL raw", base64.RawURLEncoding.EncodeToString},
		} {
			checker.add(marker.kind, encoding.name, encoding.encode([]byte(marker.value)))
		}
		for _, encoding := range []struct {
			name   string
			encode func(string) string
		}{
			{"URL query", url.QueryEscape},
			{"URL path", url.PathEscape},
		} {
			encoded := encoding.encode(marker.value)
			checker.add(marker.kind, encoding.name, encoded)
			checker.add(marker.kind, encoding.name+" lowercase", strings.ToLower(encoded))
		}
	}
	return &checker
}

func (c *Checker) add(kind, encoding, text string) {
	if text == "" {
		return
	}
	for _, existing := range c.forms {
		if existing.kind == kind && existing.text == text {
			return
		}
	}
	c.forms = append(c.forms, form{kind: kind, encoding: encoding, text: text})
}

// Find returns a description of the first marker form found in text, or an
// empty string when text is clean. The description names the marker kind and
// encoding, never the marker value.
func (c *Checker) Find(text string) string {
	for _, form := range c.forms {
		if strings.Contains(text, form.text) {
			return form.kind + " marker (" + form.encoding + ")"
		}
	}
	return ""
}

// Check fails t when text contains any planted marker, raw or encoded.
func (c *Checker) Check(t *testing.T, source, text string) {
	t.Helper()
	if hit := c.Find(text); hit != "" {
		t.Errorf("%s contains planted %s", source, hit)
	}
}

// CheckAll fails t when any of texts contains a planted marker. Callers pass
// one string per scanned surface: a log line, a response body, a header value,
// or each column of an Audit Event row.
func (c *Checker) CheckAll(t *testing.T, source string, texts ...string) {
	t.Helper()
	for i, text := range texts {
		if hit := c.Find(text); hit != "" {
			t.Errorf("%s[%d] contains planted %s", source, i, hit)
		}
	}
}

func randomHex(t *testing.T, size int) string {
	t.Helper()
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate leak marker: %v", err)
	}
	return hex.EncodeToString(buf)
}

// String makes accidental formatting of Markers show no values.
func (m Markers) String() string {
	return "Markers{[REDACTED]}"
}
