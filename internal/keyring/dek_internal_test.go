package keyring

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring/internal/db"
)

func TestNewDEKValidatesStoredVersionAndKeyLength(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, keySize)
	tests := []struct {
		name        string
		version     int64
		key         []byte
		wantErr     error
		wantVersion uint32
	}{
		{"zero version", 0, key, ErrInvalidDEK, 0},
		{"negative version", -1, key, ErrInvalidDEK, 0},
		{"version above uint32", math.MaxUint32 + 1, key, ErrInvalidDEK, 0},
		{"max uint32 version", math.MaxUint32, key, nil, math.MaxUint32},
		{"short key", 1, key[:31], ErrInvalidDEK, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := db.Dek{DekVersion: tc.version}
			got, err := newDEK(row, tc.key)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("newDEK error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("newDEK: %v", err)
			}
			if got.Version != tc.wantVersion {
				t.Errorf("Version = %d, want %d", got.Version, tc.wantVersion)
			}
			if !bytes.Equal(got.Key(), tc.key) {
				t.Errorf("Key() = %x, want %x", got.Key(), tc.key)
			}
		})
	}
}
