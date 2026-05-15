// Package session handles session code generation and state for veil.
package session

import (
	"crypto/rand"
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