//go:build !windows

package crypto

import (
	"testing"
)

func TestNewLockedBuffer(t *testing.T) {
	const size = 64
	b, err := NewLockedBuffer(size)
	if err != nil {
		t.Fatalf("NewLockedBuffer(%d) returned error: %v", size, err)
	}
	if len(b) != size {
		t.Errorf("NewLockedBuffer(%d) len = %d, want %d", size, len(b), size)
	}
	// Buffer should be writable
	b[0] = 42
	b[size-1] = 99
	if b[0] != 42 {
		t.Error("buffer[0] not writable")
	}
	if b[size-1] != 99 {
		t.Error("buffer[size-1] not writable")
	}
}

func TestSecureWipe(t *testing.T) {
	b, err := NewLockedBuffer(32)
	if err != nil {
		t.Fatalf("NewLockedBuffer failed: %v", err)
	}
	// Write known pattern
	for i := range b {
		b[i] = 0xAA
	}
	// Verify pattern is written
	allAA := true
	for _, v := range b {
		if v != 0xAA {
			allAA = false
			break
		}
	}
	if !allAA {
		t.Fatal("buffer did not contain expected pattern before wipe")
	}
	// SecureWipe should zero and unlock
	SecureWipe(b)
	// Check all bytes are zero
	for i, v := range b {
		if v != 0 {
			t.Errorf("buffer[%d] = 0x%02x, want 0x00 after SecureWipe", i, v)
		}
	}
}

func TestLockUnlock(t *testing.T) {
	b := make([]byte, 16)
	// Lock
	if err := LockBytes(b); err != nil {
		t.Fatalf("LockBytes failed: %v", err)
	}
	// Unlock
	if err := UnlockBytes(b); err != nil {
		t.Fatalf("UnlockBytes failed: %v", err)
	}
}

func TestSecureWipeNil(t *testing.T) {
	// Should not panic
	SecureWipe(nil)
}

func TestDoubleWipe(t *testing.T) {
	b, err := NewLockedBuffer(16)
	if err != nil {
		t.Fatalf("NewLockedBuffer failed: %v", err)
	}
	// First wipe
	SecureWipe(b)
	// Second wipe should not panic
	SecureWipe(b)
}

func TestLockDouble(t *testing.T) {
	b := make([]byte, 16)
	// First lock
	if err := LockBytes(b); err != nil {
		t.Fatalf("LockBytes failed: %v", err)
	}
	// Second lock should not error (idempotent)
	if err := LockBytes(b); err != nil {
		t.Errorf("LockBytes on already-locked buffer returned error: %v", err)
	}
	// Cleanup
	_ = UnlockBytes(b)
}