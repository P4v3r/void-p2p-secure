package transport

import (
	"testing"
)

func TestNew(t *testing.T) {
	pc, err := New(Config{})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if pc == nil {
		t.Fatal("New() returned nil")
	}
	defer pc.Close()
}

func TestNewWithCustomSTUN(t *testing.T) {
	pc, err := New(Config{STUNServers: []string{"stun:stun.example.com:3478"}})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer pc.Close()
}

func TestCloseIdempotent(t *testing.T) {
	pc, _ := New(Config{})
	pc.Close()
	pc.Close() // should not panic
}

func TestCloseBeforeConnect(t *testing.T) {
	pc, _ := New(Config{})
	// Close before any connection — should not panic
	pc.Close()
}

func TestCallbacks(t *testing.T) {
	pc, _ := New(Config{})
	defer pc.Close()

	msgCalled := false
	pc.OnMessage(func(data []byte) { msgCalled = true })

	iceCalled := false
	pc.OnICECandidate(func(c string) { iceCalled = true })

	// Callbacks registered without panic — verified
	_ = msgCalled
	_ = iceCalled
}

func TestSendBeforeConnected(t *testing.T) {
	pc, _ := New(Config{})
	defer pc.Close()

	err := pc.Send([]byte("hello"))
	if err == nil {
		t.Fatal("Send() before connection should error")
	}
}

func TestNewWithTorProxy(t *testing.T) {
	pc, err := New(Config{TorProxy: "127.0.0.1:9050"})
	if err != nil {
		t.Fatalf("New() with TorProxy error: %v", err)
	}
	if pc == nil {
		t.Fatal("New() returned nil")
	}
	defer pc.Close()
}

func TestNewWithTorProxyInvalid(t *testing.T) {
	// SOCKS5 proxy creation doesn't validate address at construction time,
	// so this test just verifies no panic occurs with unusual addresses.
	pc, err := New(Config{TorProxy: ""})
	if err != nil {
		t.Fatalf("New() with empty TorProxy should succeed: %v", err)
	}
	if pc == nil {
		t.Fatal("New() returned nil")
	}
	defer pc.Close()
}