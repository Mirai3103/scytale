// Package aad builds the length-prefixed additional authenticated data used by
// Scytale's version 1 encryption envelopes.
//
// The encoding is permanent: once version 1 sample ciphertexts are committed,
// changing it would make stored ciphertexts undecryptable.
//
// An AAD value is the envelope header prefix followed by the caller's fields,
// each encoded as a 4-byte big-endian length followed by that many value bytes:
//
//	prefix-length || prefix-bytes || field-length || field-bytes || ...
//
// A Text field's value is its UTF-8 bytes. A Uint32 field's value is its 4-byte
// big-endian encoding. The length prefixes make field boundaries unambiguous:
// Text("a"), Text("bc") and Text("ab"), Text("c") encode differently, and
// empty fields still carry a zero length.
//
// The version 1 envelope passes its 37-byte prefix (format_version,
// dek_version and hkdf_salt) as the header argument. The 12-byte GCM nonce is
// authenticated implicitly by GCM (J0/GHASH) and is not part of this encoding.
package aad

import (
	"encoding/binary"
)

// Field is one typed, length-prefixed AAD field. Build fields with Text or
// Uint32.
type Field struct {
	value []byte
}

// Text returns a field whose value is the UTF-8 bytes of value.
func Text(value string) Field {
	return Field{value: []byte(value)}
}

// Uint32 returns a field whose value is value encoded as 4 big-endian bytes.
func Uint32(value uint32) Field {
	encoded := make([]byte, 4)
	binary.BigEndian.PutUint32(encoded, value)
	return Field{value: encoded}
}

// Encode returns the AAD bytes for header and the ordered fields. header is
// encoded as the first length-prefixed field, so every byte of the envelope
// header prefix is bound to the ciphertext.
func Encode(header []byte, fields ...Field) []byte {
	size := 4 + len(header)
	for _, field := range fields {
		size += 4 + len(field.value)
	}
	out := make([]byte, 0, size)
	out = appendField(out, header)
	for _, field := range fields {
		out = appendField(out, field.value)
	}
	return out
}

func appendField(dst, value []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(value))) //nolint:gosec // AAD field values are bounded well below 4 GiB; the length prefix is part of v1
	return append(dst, value...)
}
