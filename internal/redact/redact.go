// Package redact wraps sensitive strings so that formatting, logging and
// marshalling never reveal their contents. Only Reveal returns the raw value.
package redact

import (
	"fmt"
	"io"
	"log/slog"
)

// Redacted is what every non-revealing representation of a Value prints.
const Redacted = "[REDACTED]"

// Value holds a sensitive string.
//
// The string is held behind a pointer so that reflection-based formatting of
// an unexported struct field, where fmt cannot call methods, prints only an
// address instead of the secret.
type Value struct {
	value *string
}

// New wraps value.
func New(value string) Value {
	return Value{value: &value}
}

// Reveal returns the wrapped value. Call it only where the raw value is needed.
func (v Value) Reveal() string {
	if v.value == nil {
		return ""
	}
	return *v.value
}

// IsEmpty reports whether the wrapped value is the empty string.
func (v Value) IsEmpty() bool {
	return v.Reveal() == ""
}

// String implements fmt.Stringer without revealing the value.
func (v Value) String() string {
	return Redacted
}

// GoString implements fmt.GoStringer without revealing the value.
func (v Value) GoString() string {
	return Redacted
}

// Format implements fmt.Formatter without revealing the value.
func (v Value) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, Redacted)
}

// LogValue implements slog.LogValuer without revealing the value.
func (v Value) LogValue() slog.Value {
	return slog.StringValue(Redacted)
}

// MarshalJSON implements json.Marshaler without revealing the value.
func (v Value) MarshalJSON() ([]byte, error) {
	return []byte(`"` + Redacted + `"`), nil
}

// MarshalText implements encoding.TextMarshaler without revealing the value.
func (v Value) MarshalText() ([]byte, error) {
	return []byte(Redacted), nil
}
