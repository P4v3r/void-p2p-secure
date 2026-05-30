package session

import (
	"regexp"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	s1, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	s2, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	if s1.Code() == s2.Code() {
		t.Error("two sessions have the same code; expected different codes")
	}
}

func TestCodeLength(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	code := s.Code()
	if len(code) != 16 {
		t.Errorf("Code() returned %d bytes; expected 16", len(code))
	}
}

func TestDisplayCodeFormat(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	display := s.DisplayCode()
	pattern := regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)

	if !pattern.MatchString(display) {
		t.Errorf("DisplayCode() = %q; expected format XXXX-XXXX (uppercase alphanumeric)", display)
	}

	// Verify it has exactly one hyphen
	hyphenCount := strings.Count(display, "-")
	if hyphenCount != 1 {
		t.Errorf("DisplayCode() = %q; expected exactly one hyphen, got %d", display, hyphenCount)
	}

	parts := strings.Split(display, "-")
	if len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) != 4 {
		t.Errorf("DisplayCode() = %q; expected two 4-character parts separated by hyphen", display)
	}
}

func TestDefaultState(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatalf("New() returned error: %v", err)
	}

	if s.State() != StateWaiting {
		t.Errorf("new session state = %v; expected StateWaiting", s.State())
	}
}

func TestStateTransitions(t *testing.T) {
	tests := []struct {
		name      string
		from      State
		to        State
		wantError bool
	}{
		{"Waiting to Connected", StateWaiting, StateConnected, false},
		{"Connected to Active", StateConnected, StateActive, false},
		{"Active to Closed", StateActive, StateClosed, false},
		{"Waiting to Active", StateWaiting, StateActive, true},
		{"Waiting to Closed", StateWaiting, StateClosed, false},
		{"Connected to Waiting", StateConnected, StateWaiting, true},
		{"Active to Connected", StateActive, StateConnected, true},
		{"Closed to any", StateClosed, StateActive, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{state: tc.from}
			err := s.SetState(tc.to)
			if tc.wantError && err == nil {
				t.Errorf("SetState(%v) from %v: expected error, got nil", tc.to, tc.from)
			}
			if !tc.wantError && err != nil {
				t.Errorf("SetState(%v) from %v: unexpected error: %v", tc.to, tc.from, err)
			}
		})
	}
}

func TestForceClose(t *testing.T) {
	tests := []struct {
		name string
		from State
	}{
		{"Waiting to Closed", StateWaiting},
		{"Connected to Closed", StateConnected},
		{"Active to Closed", StateActive},
		{"Closed to Closed", StateClosed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{state: tc.from}
			err := s.SetState(StateClosed)
			if err != nil {
				t.Errorf("SetState(StateClosed) from %v: unexpected error: %v", tc.from, err)
			}
			if s.State() != StateClosed {
				t.Errorf("SetState(StateClosed) from %v: state = %v; expected StateClosed", tc.from, s.State())
			}
		})
	}
}

func TestNewWithSecret(t *testing.T) {
	sess, err := NewWithSecret("my-password")
	if err != nil {
		t.Fatalf("NewWithSecret() returned error: %v", err)
	}
	if sess.DisplayCode() == "" {
		t.Fatal("display code should not be empty")
	}

	// Verify the code differs from the display-code-derived bytes
	displayCodeBytes := DeriveCodeWithSecret(sess.DisplayCode(), "")
	if sess.Code() == displayCodeBytes {
		t.Error("NewWithSecret should produce a different code than the display code bytes")
	}
}

func TestNewWithEmptySecret(t *testing.T) {
	sess, err := NewWithSecret("")
	if err != nil {
		t.Fatalf("NewWithSecret(\"\") returned error: %v", err)
	}
	if sess.DisplayCode() == "" {
		t.Fatal("display code should not be empty")
	}
}

func TestDeriveCodeWithSecret(t *testing.T) {
	// Same display code + same secret = same derived code
	code1 := DeriveCodeWithSecret("ABCD-EFGH", "secret")
	code2 := DeriveCodeWithSecret("ABCD-EFGH", "secret")
	if code1 != code2 {
		t.Error("same inputs should produce identical derived codes")
	}

	// Same display code + different secret = different derived code
	code3 := DeriveCodeWithSecret("ABCD-EFGH", "other-secret")
	if code1 == code3 {
		t.Error("different secrets should produce different derived codes")
	}

	// Same display code + empty secret = passthrough (raw display code bytes)
	emptyCode := DeriveCodeWithSecret("ABCD-EFGH", "")
	var expected [16]byte
	copy(expected[:], []byte("ABCDEFGH"))
	if emptyCode != expected {
		t.Errorf("empty secret should pass through raw display code bytes; got %v, want %v", emptyCode, expected)
	}
}

func TestDisplayCodeUnique(t *testing.T) {
	codes := make(map[string]bool)
	for i := 0; i < 100; i++ {
		s, err := New()
		if err != nil {
			t.Fatalf("New() returned error: %v", err)
		}

		display := s.DisplayCode()
		if codes[display] {
			t.Errorf("DisplayCode() = %q; duplicate in 100 sessions", display)
		}
		codes[display] = true
	}
}