package redact_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/testleak"
)

func TestValueNeverPrintsTheWrappedValue(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	secret := markers.Password
	value := redact.New(secret)

	representations := map[string]string{
		"Sprintf %s":   fmt.Sprintf("%s", value),
		"Sprintf %v":   fmt.Sprintf("%v", value),
		"Sprintf %q":   fmt.Sprintf("%q", value),
		"Sprintf %+v":  fmt.Sprintf("%+v", value),
		"Sprintf %#v":  fmt.Sprintf("%#v", value),
		"Sprintf %x":   fmt.Sprintf("%x", value),
		"Sprint":       fmt.Sprint(value),
		"String":       value.String(),
		"GoString":     value.GoString(),
		"struct field": fmt.Sprintf("%+v", struct{ Token redact.Value }{Token: value}),
	}
	text, err := value.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText() error = %v", err)
	}
	representations["MarshalText"] = string(text)
	encoded, err := json.Marshal(struct {
		Token redact.Value `json:"token"`
	}{Token: value})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	representations["json.Marshal"] = string(encoded)

	for name, got := range representations {
		checker.Check(t, "representation "+name, got)
		if !strings.Contains(got, redact.Redacted) {
			t.Errorf("%s = %q, want %s", name, got, redact.Redacted)
		}
	}
}

type unexportedToken struct {
	token redact.Value
}

func TestValueInUnexportedFieldNeverPrintsTheSecret(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	holder := unexportedToken{token: redact.New(markers.Password)}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		got := fmt.Sprintf(format, holder)
		checker.Check(t, "unexported field with "+format, got)
	}
}

func TestValueNeverReachesJSONOrTextLogs(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	value := redact.New(markers.Key)

	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelDebug)
	logger.Info("probe", slog.Any("direct", value), slog.Any("nested", map[string]any{"token": value}))
	logger.Info("text", "value", value)
	output := buf.String()
	checker.Check(t, "log output", output)
	if !strings.Contains(output, redact.Redacted) {
		t.Errorf("log output = %q, want %s", output, redact.Redacted)
	}
}

func TestRevealReturnsTheWrappedValue(t *testing.T) {
	value := redact.New("raw-value")
	if got := value.Reveal(); got != "raw-value" {
		t.Errorf("Reveal() = %q, want raw-value", got)
	}
	if redact.New("").IsEmpty() != true {
		t.Error("IsEmpty() on empty value = false, want true")
	}
	if redact.New("x").IsEmpty() != false {
		t.Error("IsEmpty() on non-empty value = true, want false")
	}
}
