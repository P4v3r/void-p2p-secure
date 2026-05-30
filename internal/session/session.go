// Package session handles session code generation and state management for veil.
//
// Session codes are 128-bit random values encoded as human-readable strings
// (e.g. "7A3F-9K2L"). The state machine tracks the session lifecycle:
// [StateWaiting] -> [StateConnected] -> [StateActive] -> [StateClosed].
//
// # Session Code Security
//
// By default, the raw session code is used to derive the Nostr relay channel tag.
// For MitM protection, a pre-shared secret can be mixed in via HMAC-SHA256:
//
//	sess, _ := session.NewWithSecret("my-secret")
//	fmt.Println(sess.DisplayCode()) // share this out-of-band
//
// The receiver must also know the secret to derive the correct rendezvous tag.
//
// # State Machine
//
// The state transitions are strictly enforced:
//
//	Waiting -> Connected -> Active -> Closed
//
// Forced close (any state -> Closed) is always allowed. All other invalid
// transitions return an error.
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

// State represents the connection state of a veil session.
// The valid lifecycle is: [StateWaiting] -> [StateConnected] -> [StateActive] -> [StateClosed].
// Forced close from any state is always allowed.
type State int

const (
	StateWaiting   State = iota // Waiting for peer to connect via Nostr relay.
	StateConnected               // WebRTC connected, exchanging age/ratchet keys.
	StateActive                  // Chat active, messages flowing.
	StateClosed                  // Session terminated (terminal state).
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

// Session holds the session code, display form, and connection state.
// A session is created with [New] or [NewWithSecret] and progresses through
// the state machine as the connection lifecycle advances.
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
//
// If secret is empty, the display code is used directly (no HMAC).
// This function is exported so external code (e.g. the CLI) can derive
// codes independently of session creation.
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

// SetState updates the session state. Transitions must follow:
// [StateWaiting] -> [StateConnected] -> [StateActive] -> [StateClosed].
// Forced close (any state -> [StateClosed]) is always allowed.
// Returns an error if the transition is invalid.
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