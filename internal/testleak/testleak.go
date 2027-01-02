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
	"strings"
	"testing"
)

// Markers are the secret values one test plants as a password, a token, a key
// and key material: a Root Key and a System DEK. Each is unique to the test
// that created it.
type Markers struct {
	Password string
	Token    string
	Key      string
	// RootKey is 32 raw Root Key bytes.
	RootKey []byte
	// DEK is 32 raw System DEK bytes.
	DEK []byte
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
		RootKey:  randomBytes(t, 32),
		DEK:      randomBytes(t, 32),
	}
}

// labeled returns each text marker with the name used in failure messages.
func (m Markers) labeled() []struct{ kind, value string } {
	return []struct{ kind, value string }{
		{"password", m.Password},
		{"token", m.Token},
		{"key", m.Key},
	}
}

// labeledKeyMaterial returns each binary key material marker.
func (m Markers) labeledKeyMaterial() []struct {
	kind  string
	value []byte
} {
	return []struct {
		kind  string
		value []byte
	}{
		{"root key", m.RootKey},
		{"system DEK", m.DEK},
	}
}

// Checker finds planted markers in arbitrary text. It accepts the full
// Markers set so future checks (for example Audit Event rows) can scan the
// same forms without changing the detection rules.
type Checker struct {
	markers []marker
	forms   []form
}

type marker struct {
	kind string
	raw  string
}

type form struct {
	kind     string
	encoding string
	text     string
}

// NewChecker builds a Checker for markers.
func NewChecker(markers Markers) *Checker {
	checker := &Checker{}
	for _, item := range markers.labeled() {
		checker.markers = append(checker.markers, marker{kind: item.kind, raw: item.value})
		checker.add(item.kind, "raw", item.value)
		for _, fragment := range base64Fragments(item.value) {
			checker.add(item.kind, fragment.encoding, fragment.text)
		}
	}
	for _, item := range markers.labeledKeyMaterial() {
		raw := string(item.value)
		checker.markers = append(checker.markers, marker{kind: item.kind, raw: raw})
		checker.add(item.kind, "raw", raw)
		hexValue := hex.EncodeToString(item.value)
		checker.add(item.kind, "hex", hexValue)
		checker.add(item.kind, "hex upper", strings.ToUpper(hexValue))
		for _, fragment := range base64Fragments(raw) {
			checker.add(item.kind, fragment.encoding, fragment.text)
		}
	}
	return checker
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
// empty string when text is clean. It searches text directly and after URL
// percent-decoding (form and path rules, including a second decoding pass for
// double-encoded text). The description names the marker kind and encoding,
// never the marker value.
func (c *Checker) Find(text string) string {
	if hit := c.findDirect(text); hit != "" {
		return hit
	}
	for _, decode := range []struct {
		name        string
		plusIsSpace bool
	}{
		{"URL-decoded", true},
		{"path-decoded", false},
	} {
		current := text
		for range 2 {
			decoded := percentDecode(current, decode.plusIsSpace)
			if decoded == current {
				break
			}
			if hit := c.findDirect(decoded); hit != "" {
				return strings.TrimSuffix(hit, ")") + ", " + decode.name + ")"
			}
			current = decoded
		}
	}
	return ""
}

func (c *Checker) findDirect(text string) string {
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

// base64Fragments returns the base64 characters that stay the same regardless
// of how many bytes precede or follow the marker in an encoded stream. It
// covers all three byte alignments and both the standard and URL alphabets, so
// base64("user:"+password), base64("Bearer "+token) and base64(marker+more)
// are all found.
func base64Fragments(value string) []struct{ encoding, text string } {
	raw := []byte(value)
	var fragments []struct{ encoding, text string }
	seen := make(map[string]struct{})
	add := func(encoding, text string) {
		text = strings.TrimRight(text, "=")
		if text == "" {
			return
		}
		key := encoding + "\x00" + text
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		fragments = append(fragments, struct{ encoding, text string }{encoding, text})
	}
	for _, alphabet := range []struct {
		name string
		enc  *base64.Encoding
	}{
		{"base64", base64.StdEncoding},
		{"base64 URL", base64.URLEncoding},
	} {
		for offset := 0; offset < 3; offset++ {
			data := make([]byte, offset+len(raw))
			copy(data[offset:], raw)
			encoded := alphabet.enc.EncodeToString(data)
			first := (8*offset + 5) / 6
			last := (8*offset + 8*len(raw) - 6) / 6
			if last >= len(encoded) {
				last = len(encoded) - 1
			}
			if last < first {
				continue
			}
			add(alphabet.name, encoded[first:last+1])
		}
	}
	return fragments
}

// percentDecode decodes %XX escapes without failing on stray percent signs.
// When plusIsSpace is true it also turns + into a space, matching form and
// query encoding (encodeURIComponent and URLSearchParams style escapes).
func percentDecode(text string, plusIsSpace bool) string {
	if !strings.ContainsAny(text, "%+") {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '%' && i+2 < len(text) && isHex(text[i+1]) && isHex(text[i+2]):
			out.WriteByte(hexValue(text[i+1])<<4 | hexValue(text[i+2]))
			i += 2
		case text[i] == '+' && plusIsSpace:
			out.WriteByte(' ')
		default:
			out.WriteByte(text[i])
		}
	}
	return out.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexValue(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func randomHex(t *testing.T, size int) string {
	t.Helper()
	return hex.EncodeToString(randomBytes(t, size))
}

func randomBytes(t *testing.T, size int) []byte {
	t.Helper()
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate leak marker: %v", err)
	}
	return buf
}

// String makes accidental formatting of Markers show no values.
func (m Markers) String() string {
	return "Markers{[REDACTED]}"
}
