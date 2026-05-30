package transport

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestTorTransportCreation(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping Tor test in short mode")
	}

	// Skip if Tor is not installed
	transport, err := NewTorTransport(TorConfig{
		StartupTimeout: 60 * time.Second,
	})
	if err != nil {
		t.Skip("Tor not available:", err)
	}
	defer transport.Close()

	if transport.SocksAddr() == "" {
		t.Fatal("tor transport should have a socks address")
	}
}

func TestTorTransportNotListening(t *testing.T) {
	transport := &TorTransport{}

	_, err := transport.Accept()
	if err == nil {
		t.Fatal("expected error when not listening")
	}

	if transport.OnionAddress() != "" {
		t.Fatal("expected empty onion address when not listening")
	}
}

func TestTorTransportCloseIdempotent(t *testing.T) {
	transport := &TorTransport{
		ctx:    context.Background(),
		cancel: func() {},
	}

	// Close should not panic on empty transport
	if err := transport.Close(); err != nil {
		t.Fatalf("unexpected error closing empty transport: %v", err)
	}

	// Close again should also not panic
	if err := transport.Close(); err != nil {
		t.Fatalf("unexpected error closing empty transport twice: %v", err)
	}
}

func TestTorTransportWithTor(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping Tor integration test in short mode")
	}

	// Skip if Tor is not installed
	transport, err := NewTorTransport(TorConfig{
		StartupTimeout: 60 * time.Second,
	})
	if err != nil {
		t.Skip("Tor not available:", err)
	}
	defer transport.Close()

	// Create a listener on a random port
	if err := transport.Listen(80, 0); err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	// Wait for onion address
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	onionAddr, err := transport.WaitForOnionAddress(ctx)
	if err != nil {
		t.Fatalf("failed to get onion address: %v", err)
	}

	if onionAddr == "" {
		t.Fatal("expected non-empty onion address")
	}

	t.Logf("Onion address: %s", onionAddr)

	// Should not be able to listen again
	if err := transport.Listen(80, 0); err == nil {
		t.Fatal("expected error when listening twice")
	}
}

func TestTorTransportDialTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping Tor integration test in short mode")
	}

	// Skip if Tor is not installed
	transport, err := NewTorTransport(TorConfig{
		StartupTimeout: 60 * time.Second,
	})
	if err != nil {
		t.Skip("Tor not available:", err)
	}
	defer transport.Close()

	// Try to dial a non-existent .onion address (should timeout or fail)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := transport.Dial("nonexistent12345678.onion:80")
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error when dialing non-existent address")
		}
		t.Logf("Expected dial error: %v", err)
	case <-ctx.Done():
		t.Fatal("dial timed out (expected error, not timeout)")
	}
}

func TestTorConfig(t *testing.T) {
	cfg := TorConfig{
		SocksPort:      9050,
		ControlPort:    9051,
		DataDir:        "/tmp/tor-test",
		StartupTimeout: 30 * time.Second,
	}

	if cfg.SocksPort != 9050 {
		t.Fatalf("expected socks port 9050, got %d", cfg.SocksPort)
	}

	if cfg.ControlPort != 9051 {
		t.Fatalf("expected control port 9051, got %d", cfg.ControlPort)
	}

	if cfg.DataDir != "/tmp/tor-test" {
		t.Fatalf("expected data dir /tmp/tor-test, got %s", cfg.DataDir)
	}
}

func TestTorTransportCallbackRegistration(t *testing.T) {
	transport := &TorTransport{}

	// Register callbacks (should not panic)
	transport.OnMessage(func(data []byte) {})
	transport.OnConnection(func(conn net.Conn) {})
}

func TestTorTransportSocksAddr(t *testing.T) {
	// Test that SocksAddr returns empty when no process is running
	transport := &TorTransport{}
	if transport.SocksAddr() != "" {
		t.Fatal("expected empty socks addr for empty transport")
	}
}
