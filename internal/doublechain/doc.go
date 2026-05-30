// Package doublechain implements the Double Ratchet protocol for forward-secret messaging.
// Uses libsignal-protocol-go as the underlying ratchet implementation.
package doublechain

// Import libsignal-protocol-go to pin the dependency in go.mod.
// Actual ratchet integration will be implemented in subsequent commits.
import (
	_ "github.com/crossle/libsignal-protocol-go/session"
)
