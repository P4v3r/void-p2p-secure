package ratchet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

func TestNewSession(t *testing.T) {
	s, err := NewSession("alice")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if s.IsReady() {
		t.Fatal("new session should not be ready")
	}
	if len(s.IdentityKey()) == 0 {
		t.Fatal("identity key should not be empty")
	}
}

func TestCreateKeyBundle(t *testing.T) {
	s, err := NewSession("bob")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	bundle, err := s.CreateKeyBundle()
	if err != nil {
		t.Fatalf("CreateKeyBundle: %v", err)
	}
	if len(bundle) == 0 {
		t.Fatal("key bundle should not be empty")
	}

	// Verify it's valid JSON containing expected fields.
	var parsed KeyBundle
	if err := importJSON(bundle, &parsed); err != nil {
		t.Fatalf("bundle is not valid JSON: %v", err)
	}
	if parsed.RegistrationID == 0 {
		t.Fatal("registration ID should be non-zero")
	}
	if len(parsed.IdentityKey) == 0 {
		t.Fatal("identity key should be present")
	}
	if len(parsed.PreKeyPublic) == 0 {
		t.Fatal("pre-key public should be present")
	}
	if len(parsed.SignedPreKeyPublic) == 0 {
		t.Fatal("signed pre-key public should be present")
	}
	if len(parsed.SignedPreKeySignature) == 0 {
		t.Fatal("signed pre-key signature should be present")
	}
}

func TestProcessKeyBundle(t *testing.T) {
	alice, err := NewSession("alice")
	if err != nil {
		t.Fatalf("NewSession alice: %v", err)
	}
	bob, err := NewSession("bob")
	if err != nil {
		t.Fatalf("NewSession bob: %v", err)
	}

	bobBundle, err := bob.CreateKeyBundle()
	if err != nil {
		t.Fatalf("CreateKeyBundle bob: %v", err)
	}

	err = alice.ProcessKeyBundle(bobBundle)
	if err != nil {
		t.Fatalf("ProcessKeyBundle: %v", err)
	}
	if !alice.IsReady() {
		t.Fatal("alice should be ready after processing bob's bundle")
	}
}

func TestProcessKeyBundleInvalid(t *testing.T) {
	s, err := NewSession("test")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	err = s.ProcessKeyBundle([]byte("not json"))
	if err == nil {
		t.Fatal("expected error for invalid bundle")
	}
}

func TestEncryptBeforeReady(t *testing.T) {
	s, err := NewSession("test")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	_, err = s.Encrypt([]byte("hello"))
	if err == nil {
		t.Fatal("expected error encrypting before key exchange")
	}
}

func TestEncryptDecryptFirstMessage(t *testing.T) {
	alice, bob := setupSession(t)

	plaintext := []byte("hello bob, this is alice")
	ciphertext, err := alice.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(ciphertext) == 0 {
		t.Fatal("ciphertext should not be empty")
	}
	// Ciphertext should differ from plaintext.
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext should not equal plaintext")
	}

	decrypted, err := bob.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptDecryptMultipleMessages(t *testing.T) {
	alice, bob := setupSession(t)

	for i := 0; i < 10; i++ {
		plaintext := []byte(fmt.Sprintf("message %d from alice", i))
		ciphertext, err := alice.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Encrypt message %d: %v", i, err)
		}

		decrypted, err := bob.Decrypt(ciphertext)
		if err != nil {
			t.Fatalf("Decrypt message %d: %v", i, err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("message %d mismatch: got %q, want %q", i, decrypted, plaintext)
		}
	}
}

func TestBidirectionalMessaging(t *testing.T) {
	alice, bob := setupSession(t)

	// Alice sends first message (PreKeySignalMessage).
	aliceMsg := []byte("hello from alice")
	ct, err := alice.Encrypt(aliceMsg)
	if err != nil {
		t.Fatalf("Alice Encrypt: %v", err)
	}
	pt, err := bob.Decrypt(ct)
	if err != nil {
		t.Fatalf("Bob Decrypt: %v", err)
	}
	if !bytes.Equal(pt, aliceMsg) {
		t.Fatalf("alice->bob mismatch: got %q, want %q", pt, aliceMsg)
	}

	// Bob responds (regular SignalMessage).
	bobMsg := []byte("hello from bob")
	ct, err = bob.Encrypt(bobMsg)
	if err != nil {
		t.Fatalf("Bob Encrypt: %v", err)
	}
	pt, err = alice.Decrypt(ct)
	if err != nil {
		t.Fatalf("Alice Decrypt: %v", err)
	}
	if !bytes.Equal(pt, bobMsg) {
		t.Fatalf("bob->alice mismatch: got %q, want %q", pt, bobMsg)
	}

	// Multiple round trips.
	for i := 0; i < 5; i++ {
		msg := []byte(fmt.Sprintf("round trip %d", i))

		ct, err = alice.Encrypt(msg)
		if err != nil {
			t.Fatalf("Alice Encrypt round %d: %v", i, err)
		}
		pt, err = bob.Decrypt(ct)
		if err != nil {
			t.Fatalf("Bob Decrypt round %d: %v", i, err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatalf("round %d alice->bob mismatch", i)
		}

		ct, err = bob.Encrypt(msg)
		if err != nil {
			t.Fatalf("Bob Encrypt round %d: %v", i, err)
		}
		pt, err = alice.Decrypt(ct)
		if err != nil {
			t.Fatalf("Alice Decrypt round %d: %v", i, err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatalf("round %d bob->alice mismatch", i)
		}
	}
}

func TestForwardSecrecyRatchetAdvances(t *testing.T) {
	alice, bob := setupSession(t)

	// Send several messages from alice to bob. Each message should produce
	// a different ciphertext because the ratchet advances.
	ciphertexts := make([][]byte, 5)
	for i := 0; i < 5; i++ {
		plaintext := []byte(fmt.Sprintf("forward secrecy test %d", i))
		ct, err := alice.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		ciphertexts[i] = ct

		// Bob must decrypt in order for the ratchet state to advance.
		pt, err := bob.Decrypt(ct)
		if err != nil {
			t.Fatalf("Decrypt %d: %v", i, err)
		}
		if !bytes.Equal(pt, plaintext) {
			t.Fatalf("message %d mismatch", i)
		}
	}

	// Verify that different messages produce different ciphertexts
	// (the ratchet is advancing).
	for i := 1; i < len(ciphertexts); i++ {
		if bytes.Equal(ciphertexts[i], ciphertexts[i-1]) {
			t.Fatalf("ciphertexts %d and %d should differ (ratchet should advance)", i-1, i)
		}
	}
}

func TestSecureWipe(t *testing.T) {
	s, err := NewSession("test")
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if len(s.IdentityKey()) == 0 {
		t.Fatal("identity key should exist before wipe")
	}

	s.SecureWipe()

	if s.IsReady() {
		t.Fatal("should not be ready after wipe")
	}
	if len(s.IdentityKey()) != 0 {
		t.Fatal("identity key should be empty after wipe")
	}
}

func TestLargeMessage(t *testing.T) {
	alice, bob := setupSession(t)

	// 64KB message — typical file chunk size for veil.
	plaintext := make([]byte, 64*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	ciphertext, err := alice.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt large: %v", err)
	}

	decrypted, err := bob.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decrypt large: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("large message mismatch")
	}
}

func TestEmptyMessage(t *testing.T) {
	alice, bob := setupSession(t)

	ciphertext, err := alice.Encrypt([]byte{})
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}

	decrypted, err := bob.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}
	if len(decrypted) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(decrypted))
	}
}

// setupSession creates two sessions and establishes a bidirectional channel.
// Alice processes Bob's bundle and sends the first message so that both
// sides have established sessions.
func setupSession(t *testing.T) (*Session, *Session) {
	t.Helper()

	alice, err := NewSession("alice")
	if err != nil {
		t.Fatalf("NewSession alice: %v", err)
	}
	bob, err := NewSession("bob")
	if err != nil {
		t.Fatalf("NewSession bob: %v", err)
	}

	bobBundle, err := bob.CreateKeyBundle()
	if err != nil {
		t.Fatalf("CreateKeyBundle bob: %v", err)
	}

	err = alice.ProcessKeyBundle(bobBundle)
	if err != nil {
		t.Fatalf("ProcessKeyBundle: %v", err)
	}

	// Alice sends a handshake message to establish Bob's session.
	ciphertext, err := alice.Encrypt([]byte("handshake"))
	if err != nil {
		t.Fatalf("handshake encrypt: %v", err)
	}
	_, err = bob.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("handshake decrypt: %v", err)
	}

	return alice, bob
}

// importJSON is a test helper to unmarshal JSON.
func importJSON(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}
