// Package session handles session code generation and state for veil.
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

// State represents the connection state.
type State int

const (
	StateWaiting   State = iota // waiting for peer to connect
	StateConnected               // WebRTC connected, exchanging age keys
	StateActive                  // chat active, messages flowing
	StateClosed                  // session terminated
)

// String returns the string representation of the state.
func (s State) String() string {
	switch s {
	case StateWaiting:
		return "Waiting"
	case StateConnected:
		return "Connected"
	case StateActive:
		return "Active"
	case StateClosed:
		return "Closed"
	default:
		return "Unknown"
	}
}

// Session holds the session code and state.
type Session struct {
	code    [16]byte // 128-bit random session identifier
	state   State
	display string // cached base32 display form like "7A3F-9K2L"
}

// New creates a new session with a random 16-byte code (crypto/rand).
func New() (*Session, error) {
	sess, err := newSession()
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// NewWithSecret creates a new session with a pre-shared secret mixed into the
// session code via HMAC-SHA256. The derived code prevents relay-based MitM
// attacks — an attacker who intercepts the display code cannot derive the
// correct rendezvous tag without the secret.
func NewWithSecret(secret string) (*Session, error) {
	sess, err := newSession()
	if err != nil {
		return nil, err
	}

	if secret != "" {
		sess.code = DeriveCodeWithSecret(sess.display, secret)
	}

	return sess, nil
}

// DeriveCodeWithSecret derives a rendezvous code by mixing a pre-shared secret
// with a display code string via HMAC-SHA256. Both sender and receiver call
// this with the same (displayCode, secret) pair to produce the same [16]byte
// for rendezvous tag derivation.
func DeriveCodeWithSecret(displayCode string, secret string) [16]byte {
	clean := strings.ReplaceAll(displayCode, "-", "")
	var code [16]byte
	copy(code[:], []byte(clean))

	if secret == "" {
		return code
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(code[:])
	copy(code[:], mac.Sum(nil)[:16])
	return code
}

// newSession creates a session with a random 16-byte code.
func newSession() (*Session, error) {
	var code [16]byte
	if _, err := rand.Read(code[:]); err != nil {
		return nil, err
	}

	// Encode with base32 (RFC 4648, no padding, uppercase)
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(code[:])
	// Take first 8 chars and insert hyphen after position 4
	display := strings.ToUpper(encoded[:4]) + "-" + strings.ToUpper(encoded[4:8])

	return &Session{
		code:    code,
		state:   StateWaiting,
		display: display,
	}, nil
}

// Code returns the raw 16-byte session code.
func (s *Session) Code() [16]byte {
	return s.code
}

// DisplayCode returns the human-readable session code (e.g. "7A3F-9K2L").
func (s *Session) DisplayCode() string {
	return s.display
}

// State returns the current session state.
func (s *Session) State() State {
	return s.state
}

// SetState updates the session state. Must follow: Waiting→Connected→Active→Closed.
// Returns error if the transition is invalid.
func (s *Session) SetState(newState State) error {
	// Forced close from any state is always allowed
	if newState == StateClosed {
		s.state = newState
		return nil
	}

	// Validate transition
	valid := false
	switch s.state {
	case StateWaiting:
		valid = newState == StateConnected
	case StateConnected:
		valid = newState == StateActive
	case StateActive:
		valid = false // only forced close allowed
	case StateClosed:
		valid = false // terminal state
	}

	if !valid {
		return errors.New("invalid state transition")
	}

	s.state = newState
	return nil
}