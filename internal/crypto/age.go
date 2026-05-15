// Package crypto provides age/X25519 encryption helpers for the veil messenger.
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
func GenerateIdentity() (*age.X25519Identity, error) {
	return age.GenerateX25519Identity()
}

// Encrypt encrypts plaintext with the given age recipient(s).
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

// Decrypt decrypts ciphertext using the given age identity.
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

// EncryptToPeer encrypts plaintext to a peer's public key (recipient string).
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

// DecryptFromPeer decrypts ciphertext from a peer using our identity.
func DecryptFromPeer(ciphertext []byte, id *age.X25519Identity) ([]byte, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	return Decrypt(ciphertext, id)
}