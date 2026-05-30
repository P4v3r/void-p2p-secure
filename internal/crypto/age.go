// Package crypto provides age/X25519 encryption helpers for the veil messenger.
//
// This package wraps filippo.io/age to provide simple, stateless encryption
// and decryption functions using X25519 key pairs. All keys are ephemeral and
// never persisted to disk.
//
// # Usage
//
//	identity, _ := crypto.GenerateIdentity()
//	recipient := identity.Recipient().String()
//
//	ciphertext, _ := crypto.EncryptToPeer([]byte("secret"), recipient)
//	plaintext, _ := crypto.DecryptFromPeer(ciphertext, identity)
//
// # Security Notes
//
//   - Keys are generated with crypto/rand and are cryptographically random.
//   - The underlying age library uses X25519 ECDH and ChaCha20-Poly1305.
//   - For forward-secret messaging, use the ratchet package instead.
//   - Memory-locking utilities are available in the memlock subpackage
//     (build-tagged for non-Windows platforms).
package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

// GenerateIdentity creates a new ephemeral X25519 age identity.
// The identity contains a random private key; the corresponding public key
// can be obtained via identity.Recipient().String() for sharing with peers.
func GenerateIdentity() (*age.X25519Identity, error) {
	return age.GenerateX25519Identity()
}

// Encrypt encrypts plaintext with the given age recipient(s).
// Returns the age-armored ciphertext. At least one recipient is required.
func Encrypt(plaintext []byte, recipients ...age.Recipient) ([]byte, error) {
	if recipients == nil || len(recipients) == 0 {
		return nil, errors.New("no recipients provided")
	}

	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return nil, err
	}

	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}

	if err := w.Close(); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// Decrypt decrypts age-armored ciphertext using the given identity.
// Returns the plaintext or an error if decryption fails (wrong key, tampered data).
func Decrypt(ciphertext []byte, id age.Identity) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		return nil, err
	}

	plaintext, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// EncryptToPeer encrypts plaintext to a peer's public key.
// The recipient string is in age format (e.g. "age1abc...").
// This is a convenience wrapper that parses the recipient string and calls [Encrypt].
func EncryptToPeer(plaintext []byte, recipient string) ([]byte, error) {
	if recipient == "" {
		return nil, errors.New("empty recipient")
	}

	recipients, err := age.ParseRecipients(strings.NewReader(recipient))
	if err != nil {
		return nil, fmt.Errorf("parsing recipient: %w", err)
	}
	if len(recipients) == 0 {
		return nil, errors.New("no valid recipients found")
	}

	return Encrypt(plaintext, recipients...)
}

// DecryptFromPeer decrypts ciphertext from a peer using our X25519 identity.
// This is a convenience wrapper around [Decrypt] with a nil-check.
func DecryptFromPeer(ciphertext []byte, id *age.X25519Identity) ([]byte, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	return Decrypt(ciphertext, id)
}