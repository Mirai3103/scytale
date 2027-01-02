package aad_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

func TestEncodeIsLengthPrefixedAndOrdered(t *testing.T) {
	t.Parallel()
	header := []byte{0x01, 0x02}
	got := aad.Encode(header, aad.Text("system"), aad.Uint32(1))
	want, err := hex.DecodeString(
		"00000002" + "0102" + // header
			"00000006" + "73797374656d" + // "system"
			"00000004" + "00000001", // uint32 1
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encode() = %x, want %x", got, want)
	}
}

func TestEncodeDisambiguatesFieldBoundaries(t *testing.T) {
	t.Parallel()
	left := aad.Encode(nil, aad.Text("a"), aad.Text("bc"))
	right := aad.Encode(nil, aad.Text("ab"), aad.Text("c"))
	if bytes.Equal(left, right) {
		t.Fatalf("fields \"a\",\"bc\" and \"ab\",\"c\" produced the same AAD: %x", left)
	}
}

func TestEncodeCoversEmptyFieldsAndOrder(t *testing.T) {
	t.Parallel()
	empty := aad.Encode(nil, aad.Text(""))
	if !bytes.Equal(empty, []byte{0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("Encode(nil, Text(\"\")) = %x, want two zero-length prefixes", empty)
	}
	first := aad.Encode(nil, aad.Text("a"), aad.Text("b"))
	second := aad.Encode(nil, aad.Text("b"), aad.Text("a"))
	if bytes.Equal(first, second) {
		t.Fatal("reordering fields did not change the AAD")
	}
}

func TestEncodeDistinguishesTypedFields(t *testing.T) {
	t.Parallel()
	text := aad.Encode(nil, aad.Text("1"))
	number := aad.Encode(nil, aad.Uint32(1))
	if bytes.Equal(text, number) {
		t.Fatal("Text(\"1\") and Uint32(1) produced the same AAD")
	}
}

func TestUint32IsBigEndian(t *testing.T) {
	t.Parallel()
	got := aad.Encode(nil, aad.Uint32(0x01020304))
	want := []byte{0, 0, 0, 0, 0, 0, 0, 4, 0x01, 0x02, 0x03, 0x04}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encode(Uint32(0x01020304)) = %x, want %x", got, want)
	}
}
