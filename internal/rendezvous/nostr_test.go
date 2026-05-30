package rendezvous

import (
	"testing"
)

func TestTagDerivation(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	tag1 := deriveTag(code)
	tag2 := deriveTag(code)
	if tag1 != tag2 {
		t.Fatal("same code should produce same tag")
	}
	if len(tag1) != 12 {
		t.Fatalf("tag should be 12 hex chars, got %d", len(tag1))
	}
}

func TestDifferentCodesDifferentTags(t *testing.T) {
	code1 := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	code2 := [16]byte{15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	if deriveTag(code1) == deriveTag(code2) {
		t.Fatal("different codes should produce different tags")
	}
}

func TestNewRendezvous(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	r, err := New(code, nil) // nil uses default relay
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if r.Tag() != deriveTag(code) {
		t.Fatal("Tag() mismatch")
	}
	// Verify ephemeral keys are present.
	if r.privKey == "" {
		t.Fatal("privKey should not be empty")
	}
	if r.pubKey == "" {
		t.Fatal("pubKey should not be empty")
	}
	defer r.Close()
}

func TestCloseIdempotent(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	r, _ := New(code, nil)
	r.Close()
	r.Close() // should not panic
}

func TestNewRendezvousWithCustomRelays(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	relays := []string{"wss://relay.example.com", "wss://relay2.example.com"}
	r, err := New(code, relays)
	if err != nil {
		t.Fatalf("New() with custom relays error: %v", err)
	}
	defer r.Close()

	// Tag should be the same regardless of relay URLs.
	if r.Tag() != deriveTag(code) {
		t.Fatal("Tag() mismatch with custom relays")
	}
}

func TestTagIsHex(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	tag := deriveTag(code)
	for _, c := range tag {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("tag contains non-hex char: %c", c)
		}
	}
}

func TestICEChannelNotNil(t *testing.T) {
	code := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	r, err := New(code, nil)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer r.Close()

	ch := r.ICEChannel()
	if ch == nil {
		t.Fatal("ICEChannel() should not return nil")
	}
}

func TestPrivateRelayFiltering(t *testing.T) {
	code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	r, err := New(code, []string{"wss://relay.damus.io"}, WithPrivateRelay(PrivateRelayConfig{
		Enabled:    true,
		AllowedPKs: []string{"abc123", "def456"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Should accept allowed pubkey
	if !r.isAllowedPubkey("abc123") {
		t.Fatal("should accept allowed pubkey")
	}

	// Should reject unknown pubkey
	if r.isAllowedPubkey("unknown") {
		t.Fatal("should reject unknown pubkey")
	}

	// Should accept any pubkey when disabled
	r.privateRelay.Enabled = false
	if !r.isAllowedPubkey("unknown") {
		t.Fatal("should accept any pubkey when disabled")
	}
}

func TestPrivateRelayDisabledByDefault(t *testing.T) {
	code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	r, err := New(code, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Should accept any pubkey when private relay is disabled (default)
	if !r.isAllowedPubkey("anypubkey") {
		t.Fatal("should accept any pubkey when disabled")
	}
}

func TestPrivateRelayRejectAllWhenEmpty(t *testing.T) {
	code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	r, err := New(code, []string{"wss://relay.damus.io"}, WithPrivateRelay(PrivateRelayConfig{
		Enabled:    true,
		AllowedPKs: []string{}, // empty list
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Should reject all pubkeys when allowed list is empty
	if r.isAllowedPubkey("anypubkey") {
		t.Fatal("should reject all pubkeys when allowed list is empty")
	}
}

func TestWithTorProxy(t *testing.T) {
	code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	r, err := New(code, nil, WithTorProxy("127.0.0.1:9050"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.torProxy != "127.0.0.1:9050" {
		t.Fatalf("expected torProxy '127.0.0.1:9050', got '%s'", r.torProxy)
	}
}

func TestTorProxyOptionNotSet(t *testing.T) {
	code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	r, err := New(code, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.torProxy != "" {
		t.Fatalf("expected empty torProxy, got '%s'", r.torProxy)
	}
}