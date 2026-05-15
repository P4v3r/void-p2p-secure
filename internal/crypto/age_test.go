package crypto

import (
	"bytes"
	"testing"

	"filippo.io/age"
)

func TestGenerateIdentity(t *testing.T) {
	id1, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity() returned error: %v", err)
	}
	if id1 == nil {
		t.Fatal("GenerateIdentity() returned nil identity")
	}

	id2, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity() returned error: %v", err)
	}
	if id2 == nil {
		t.Fatal("GenerateIdentity() returned nil identity")
	}

	// Two calls must produce different identities.
	if id1.Recipient().String() == id2.Recipient().String() {
		t.Fatal("GenerateIdentity() returned identical identities")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity() returned error: %v", err)
	}

	tests := []struct {
		name   string
		plain  []byte
	}{
		{"simple text", []byte("hello veil")},
		{"empty", []byte{}},
		{"1MB", bytes.Repeat([]byte("x"), 1<<20)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cipher, err := Encrypt(tc.plain, id.Recipient())
			if err != nil {
				t.Fatalf("Encrypt() returned error: %v", err)
			}

			plain, err := Decrypt(cipher, id)
			if err != nil {
				t.Fatalf("Decrypt() returned error: %v", err)
			}

			if !bytes.Equal(plain, tc.plain) {
				t.Fatalf("decrypted plaintext does not match original: got %d bytes, want %d", len(plain), len(tc.plain))
			}
		})
	}
}

func TestEncryptNoRecipients(t *testing.T) {
	// No recipients at all (empty variadic)
	_, err := Encrypt([]byte("hello"))
	if err == nil {
		t.Fatal("Encrypt() with no recipients expected error, got nil")
	}

	// Explicit empty slice
	_, err = Encrypt([]byte("hello"), []age.Recipient{}...)
	if err == nil {
		t.Fatal("Encrypt(empty slice) expected error, got nil")
	}
}

func TestEncryptToPeer(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity() returned error: %v", err)
	}

	peerKey := id.Recipient().String()
	plaintext := []byte("secret message from peer")

	cipher, err := EncryptToPeer(plaintext, peerKey)
	if err != nil {
		t.Fatalf("EncryptToPeer() returned error: %v", err)
	}

	decrypted, err := DecryptFromPeer(cipher, id)
	if err != nil {
		t.Fatalf("DecryptFromPeer() returned error: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted plaintext does not match original")
	}
}

func TestTamperDetection(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity() returned error: %v", err)
	}

	cipher, err := Encrypt([]byte("original message"), id.Recipient())
	if err != nil {
		t.Fatalf("Encrypt() returned error: %v", err)
	}

	// Tamper with the ciphertext.
	tampered := make([]byte, len(cipher))
	copy(tampered, cipher)
	tampered[len(tampered)/2] ^= 0xFF

	_, err = Decrypt(tampered, id)
	if err == nil {
		t.Fatal("Decrypt(tampered ciphertext) expected error, got nil")
	}
}