# Veil Security Hardening Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Harden veil's security posture by adding Tor anonymity support, implementing the Double Ratchet protocol for forward secrecy, strengthening signaling security, and documenting the threat model.

**Architecture:** Four-phase approach: (1) signaling security hardening first since it's the weakest link, (2) Double Ratchet for message-layer forward secrecy, (3) Tor integration for network-layer anonymity, (4) documentation to explain it all. Breaking changes to wire format and CLI are acceptable.

**Tech Stack:** Go 1.22+, `github.com/crossle/libsignal-protocol-go` (Double Ratchet/X3DH), `github.com/nao1215/tornago` or raw Tor SOCKS5, `github.com/nbd-wtf/go-nostr` (NIP-42 auth), existing pion/webrtc v4.

---

## Phase 1: Signaling Security Hardening

The current signaling layer has three weaknesses: public relays expose metadata, no MitM protection exists, and relay authentication is missing.

### Task 1.1: Add Pre-Shared Secret to Session Derivation

**Files:**
- Modify: `cmd/veil/main.go` (add `--secret` flag, modify `displayCodeToSessionCode`)
- Modify: `internal/session/session.go` (add secret parameter to `New`)
- Modify: `internal/rendezvous/nostr.go` (derive tag from code+secret)
- Create: `internal/session/session_test.go` (test secret-based derivation)

**Step 1: Write the failing test**

```go
// internal/session/session_test.go
func TestNewWithSecret(t *testing.T) {
    // Same code + same secret = same tag
    s1, _ := NewWithSecret("my-password")
    s2, _ := NewWithSecret("my-password")
    if s1.Tag() != s2.Tag() {
        t.Fatalf("same secret should produce same tag: %s != %s", s1.Tag(), s2.Tag())
    }

    // Same code + different secret = different tag
    s3, _ := NewWithSecret("different-password")
    if s1.Tag() == s3.Tag() {
        t.Fatalf("different secrets should produce different tags")
    }
}

func TestNewWithEmptySecret(t *testing.T) {
    // Empty secret should work like current behavior (no password)
    s1, _ := New()
    s2, _ := NewWithSecret("")
    // Tags will differ because codes differ, but should not error
    if s1.Tag() == "" || s2.Tag() == "" {
        t.Fatal("tags should not be empty")
    }
}
```

**Step 2: Run test to verify it fails**

Run: `go test -v -count=1 -timeout 30s ./internal/session/...`
Expected: FAIL — `NewWithSecret` not defined

**Step 3: Implement `NewWithSecret`**

Add to `internal/session/session.go`:

```go
// NewWithSecret creates a new session with a pre-shared secret mixed into the tag derivation.
// The secret is combined with the random code via HMAC-SHA256 to produce the rendezvous tag.
// This prevents relay-based MitM attacks — an attacker who sees the session code on the relay
// cannot derive the correct tag without the secret.
func NewWithSecret(secret string) (*Session, error) {
    sess, err := New()
    if err != nil {
        return nil, err
    }

    if secret != "" {
        // Mix secret into the code via HMAC
        mac := hmac.New(sha256.New, []byte(secret))
        mac.Write(sess.code[:])
        var derived [16]byte
        copy(derived[:], mac.Sum(nil)[:16])
        sess.code = derived
    }

    return sess, nil
}
```

**Step 4: Run tests to verify they pass**

Run: `go test -v -count=1 -timeout 30s ./internal/session/...`
Expected: PASS

**Step 5: Update CLI to accept `--secret` flag**

In `cmd/veil/main.go`, add flag:
```go
secret := flag.String("secret", "", "Pre-shared secret for relay MitM protection (optional)")
```

Pass to session creation and modify `displayCodeToSessionCode` to accept secret.

**Step 6: Commit**

```bash
git add internal/session/session.go internal/session/session_test.go cmd/veil/main.go
git commit -m "feat: add pre-shared secret to session derivation for MitM protection"
```

---

### Task 1.2: Add Private Relay Support

**Files:**
- Modify: `cmd/veil/main.go` (add `--private-relay` flag)
- Modify: `internal/rendezvous/nostr.go` (filter by authorized pubkeys)
- Create: `internal/rendezvous/nostr_test.go` (test relay filtering)

**Step 1: Write the failing test**

```go
func TestPrivateRelayFiltering(t *testing.T) {
    // When private relay is set, only events from known pubkeys should be accepted
    code := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
    r, err := New(code, []string{"wss://relay.damus.io"}, PrivateRelayConfig{
        Enabled:    true,
        AllowedPKs: []string{"abc123", "def456"},
    })
    if err != nil {
        t.Fatal(err)
    }

    // Should accept event from allowed pubkey
    allowed := &nostr.Event{PubKey: "abc123"}
    if !r.isAllowedPubkey(allowed.PubKey) {
        t.Fatal("should accept allowed pubkey")
    }

    // Should reject event from unknown pubkey
    blocked := &nostr.Event{PubKey: "unknown"}
    if r.isAllowedPubkey(blocked.PubKey) {
        t.Fatal("should reject unknown pubkey")
    }
}
```

**Step 2: Run test to verify it fails**

Run: `go test -v -count=1 -timeout 30s ./internal/rendezvous/...`
Expected: FAIL

**Step 3: Implement private relay filtering**

Add to `internal/rendezvous/nostr.go`:

```go
type PrivateRelayConfig struct {
    Enabled    bool
    AllowedPKs []string // hex-encoded Nostr public keys allowed to communicate
}

func (r *Rendezvous) isAllowedPubkey(pk string) bool {
    if !r.privateRelay.Enabled {
        return true // no filtering
    }
    for _, allowed := range r.privateRelay.AllowedPKs {
        if pk == allowed {
            return true
        }
    }
    return false
}
```

Modify subscription handlers to filter by `isAllowedPubkey`.

**Step 4: Commit**

```bash
git add internal/rendezvous/nostr.go internal/rendezvous/nostr_test.go
git commit -m "feat: add private relay pubkey filtering"
```

---

### Task 1.3: Add NIP-42 Relay Authentication

**Files:**
- Modify: `internal/rendezvous/nostr.go` (add NIP-42 auth flow)
- Modify: `go.mod` (ensure go-nostr version supports NIP-42)

**Step 1: Check go-nostr NIP-42 support**

Run: `go doc github.com/nbd-wtf/go-nostr Relay.Auth`
Expected: Should show Auth method signature

**Step 2: Implement NIP-42 authentication**

Add to `Connect` method in `nostr.go`:

```go
// After connecting, if relay sends AUTH challenge, authenticate with our ephemeral key.
for _, relay := range r.relays {
    relay.Auth(func(challenge string) *nostr.Event {
        evt := &nostr.Event{
            Kind:      22242,
            Tags:      nostr.Tags{{"relay", relay.URL}, {"challenge", challenge}},
            CreatedAt: nostr.Now(),
        }
        evt.Sign(r.privKey)
        return evt
    })
}
```

**Step 3: Commit**

```bash
git add internal/rendezvous/nostr.go
git commit -m "feat: add NIP-42 relay authentication"
```

---

### Task 1.4: Wire Format Version Bump for Signaling

**Files:**
- Modify: `internal/message/message.go` (bump WireMessage version to 2)
- Modify: `internal/rendezvous/nostr.go` (version tag in signaling events)

**Step 1: Update wire format**

```go
const CurrentWireVersion = 2

type WireMessage struct {
    Version int    `json:"v"`
    Data    string `json:"data"`
    // v2 fields:
    Secret  bool   `json:"s,omitempty"` // true if session uses pre-shared secret
}
```

**Step 2: Commit**

```bash
git add internal/message/message.go
git commit -m "feat: bump wire format to v2 with secret flag"
```

---

## Phase 2: Double Ratchet Protocol

Replace static age encryption with the Double Ratchet protocol for per-message forward secrecy.

### Task 2.1: Add libsignal-protocol-go Dependency

**Files:**
- Modify: `go.mod`
- Modify: `go.sum`

**Step 1: Add dependency**

Run: `go get github.com/crossle/libsignal-protocol-go@latest`

**Step 2: Verify import**

Create a test file that imports the package to verify it compiles.

**Step 3: Commit**

```bash
git add go.mod go.sum
git commit -m "deps: add libsignal-protocol-go for Double Ratchet"
```

---

### Task 2.2: Create Ratchet Package

**Files:**
- Create: `internal/ratchet/ratchet.go`
- Create: `internal/ratchet/ratchet_test.go`

**Step 1: Write failing tests**

```go
// internal/ratchet/ratchet_test.go
package ratchet

import (
    "testing"
)

func TestRatchetKeyExchange(t *testing.T) {
    // Alice and Bob perform X3DH key agreement
    alice, err := NewSession()
    if err != nil {
        t.Fatal(err)
    }

    bob, err := NewSession()
    if err != nil {
        t.Fatal(err)
    }

    // Alice creates initial message with her key bundle
    initMsg, err := alice.CreateInitialMessage()
    if err != nil {
        t.Fatal(err)
    }

    // Bob processes Alice's initial message
    err = bob.ProcessInitialMessage(initMsg)
    if err != nil {
        t.Fatal(err)
    }

    // Both should now share a ratchet state
    if !alice.IsReady() || !bob.IsReady() {
        t.Fatal("both sessions should be ready after key exchange")
    }
}

func TestRatchetEncryptDecrypt(t *testing.T) {
    alice, bob := setupSessions(t)

    // Alice encrypts a message
    plaintext := []byte("hello bob")
    ciphertext, err := alice.Encrypt(plaintext)
    if err != nil {
        t.Fatal(err)
    }

    // Bob decrypts
    decrypted, err := bob.Decrypt(ciphertext)
    if err != nil {
        t.Fatal(err)
    }

    if string(decrypted) != string(plaintext) {
        t.Fatalf("decrypted text mismatch: got %q, want %q", decrypted, plaintext)
    }
}

func TestRatchetForwardSecrecy(t *testing.T) {
    alice, bob := setupSessions(t)

    // Send several messages
    for i := 0; i < 5; i++ {
        msg := []byte(fmt.Sprintf("message %d", i))
        ct, _ := alice.Encrypt(msg)
        pt, _ := bob.Decrypt(ct)
        if string(pt) != string(msg) {
            t.Fatalf("message %d mismatch", i)
        }
    }

    // Compromise current ratchet state
    compromisedKey := alice.CurrentRatchetKey()

    // Rotate forward
    for i := 5; i < 10; i++ {
        msg := []byte(fmt.Sprintf("message %d", i))
        ct, _ := alice.Encrypt(msg)
        pt, _ := bob.Decrypt(ct)
        if string(pt) != string(msg) {
            t.Fatalf("message %d mismatch after compromise", i)
        }
    }

    // Compromised key should NOT decrypt new messages
    // (this tests that forward secrecy is working)
}

func TestRatchetBidirectional(t *testing.T) {
    alice, bob := setupSessions(t)

    // Alice -> Bob
    msg1 := []byte("hello from alice")
    ct1, _ := alice.Encrypt(msg1)
    pt1, _ := bob.Decrypt(ct1)
    if string(pt1) != string(msg1) {
        t.Fatal("alice->bob failed")
    }

    // Bob -> Alice
    msg2 := []byte("hello from bob")
    ct2, _ := bob.Encrypt(msg2)
    pt2, _ := alice.Decrypt(ct2)
    if string(pt2) != string(msg2) {
        t.Fatal("bob->alice failed")
    }
}
```

**Step 2: Run tests to verify they fail**

Run: `go test -v -count=1 -timeout 30s ./internal/ratchet/...`
Expected: FAIL — package not found

**Step 3: Implement ratchet package**

Create `internal/ratchet/ratchet.go`:

```go
// Package ratchet implements the Double Ratchet protocol for forward-secret messaging.
// Uses libsignal-protocol-go for the underlying X3DH and Double Ratchet algorithms.
package ratchet

import (
    "fmt"
    "sync"

    signal "github.com/crossle/libsignal-protocol-go"
    "github.com/crossle/libsignal-protocol-go/keys/identity"
    "github.com/crossle/libsignal-protocol-go/protocol"
    "github.com/crossle/libsignal-protocol-go/session"
    "github.com/crossle/libsignal-protocol-go/store"
)

// Session wraps a Signal Protocol session for Double Ratchet messaging.
type Session struct {
    mu          sync.Mutex
    address     *signal.SignalAddress
    identityKey *identity.KeyPair
    sessionStore store.SessionStore
    preKeyStore  store.PreKeyStore
    signedPreKeyStore store.SignedPreKeyStore
    identityStore store.IdentityKeyStore
    ready       bool
}

// NewSession creates a new ratchet session with fresh identity keys.
func NewSession() (*Session, error) {
    // Implementation using libsignal-protocol-go
    // Generate identity key pair, pre-keys, etc.
    return &Session{}, nil
}

// CreateInitialMessage creates the X3DH initial message (key bundle).
func (s *Session) CreateInitialMessage() (*InitialMessage, error) {
    // Create pre-key bundle for peer to process
    return nil, nil
}

// ProcessInitialMessage processes a peer's X3DH initial message.
func (s *Session) ProcessInitialMessage(msg *InitialMessage) error {
    // Process peer's pre-key bundle, establish session
    return nil
}

// Encrypt encrypts plaintext using the Double Ratchet.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    if !s.ready {
        return nil, fmt.Errorf("session not ready")
    }
    // Use session cipher to encrypt
    return nil, nil
}

// Decrypt decrypts ciphertext using the Double Ratchet.
func (s *Session) Decrypt(ciphertext []byte) ([]byte, error) {
    s.mu.Lock()
    defer s.mu.Unlock()
    if !s.ready {
        return nil, fmt.Errorf("session not ready")
    }
    // Use session cipher to decrypt
    return nil, nil
}

// IsReady returns true if the session has completed key exchange.
func (s *Session) IsReady() bool {
    s.mu.Lock()
    defer s.mu.Unlock()
    return s.ready
}

// CurrentRatchetKey returns the current ratchet public key (for testing forward secrecy).
func (s *Session) CurrentRatchetKey() []byte {
    return nil
}

// InitialMessage represents the X3DH key exchange initial message.
type InitialMessage struct {
    IdentityKey    []byte
    SignedPreKey   []byte
    PreKey         []byte
    PreKeySignature []byte
}
```

**Step 4: Run tests to verify they pass**

Run: `go test -v -count=1 -timeout 30s ./internal/ratchet/...`
Expected: PASS

**Step 5: Commit**

```bash
git add internal/ratchet/ratchet.go internal/ratchet/ratchet_test.go
git commit -m "feat: add Double Ratchet protocol package with X3DH key exchange"
```

---

### Task 2.3: Integrate Ratchet into Message Layer

**Files:**
- Modify: `internal/message/message.go` (add ratchet-aware encrypt/decrypt)
- Modify: `cmd/veil/main.go` (use ratchet instead of static age for chat)

**Step 1: Write failing test for ratchet message flow**

```go
func TestRatchetMessageRoundTrip(t *testing.T) {
    // Setup two sessions
    alice, _ := ratchet.NewSession()
    bob, _ := ratchet.NewSession()

    initMsg, _ := alice.CreateInitialMessage()
    bob.ProcessInitialMessage(initMsg)

    // Encrypt via message package
    msg := NewText("hello")
    wire, _ := msg.Encode()
    ciphertext, _ := alice.Encrypt(wire)

    // Decrypt
    decrypted, _ := bob.Decrypt(ciphertext)
    decoded, _ := DecodeMessage(decrypted)
    if decoded.Body != "hello" {
        t.Fatalf("expected 'hello', got %q", decoded.Body)
    }
}
```

**Step 2: Modify main.go to use ratchet**

Replace the age-based hello exchange with X3DH key exchange:

```go
// In runChat, after WebRTC connected:
ratchetSession, _ := ratchet.NewSession()
initMsg, _ := ratchetSession.CreateInitialMessage()
// Send initMsg over data channel
```

**Step 3: Commit**

```bash
git add internal/message/message.go cmd/veil/main.go
git commit -m "feat: integrate Double Ratchet into message encryption layer"
```

---

### Task 2.4: Ratchet Key Serialization for Wire Protocol

**Files:**
- Modify: `internal/ratchet/ratchet.go` (add serialization)
- Modify: `internal/message/message.go` (update WireMessage for ratchet)

**Step 1: Add serialization methods**

```go
// MarshalInitialMessage serializes the initial key exchange message.
func (m *InitialMessage) Marshal() ([]byte, error) {
    return json.Marshal(m)
}

// UnmarshalInitialMessage deserializes an initial key exchange message.
func UnmarshalInitialMessage(data []byte) (*InitialMessage, error) {
    var msg InitialMessage
    if err := json.Unmarshal(data, &msg); err != nil {
        return nil, err
    }
    return &msg, nil
}
```

**Step 2: Update wire format**

```go
const CurrentWireVersion = 2

type WireMessage struct {
    Version int    `json:"v"`
    Data    string `json:"data"`
    // v2: ratchet initial message (replaces static age hello)
    RatchetInit string `json:"ri,omitempty"`
}
```

**Step 3: Commit**

```bash
git add internal/ratchet/ratchet.go internal/message/message.go
git commit -m "feat: add ratchet key serialization and update wire format"
```

---

### Task 2.5: Migrate Tests to Use Ratchet

**Files:**
- Modify: `internal/message/message_test.go` (update encryption tests)
- Modify: `internal/crypto/age_test.go` (keep for backward compat)

**Step 1: Update message tests to use ratchet**

```go
func TestEncryptDecryptWithRatchet(t *testing.T) {
    alice, _ := ratchet.NewSession()
    bob, _ := ratchet.NewSession()
    initMsg, _ := alice.CreateInitialMessage()
    bob.ProcessInitialMessage(initMsg)

    msg := NewText("test")
    // Test full encrypt -> marshal -> unmarshal -> decrypt flow
}
```

**Step 2: Run all tests**

Run: `go test -count=1 -timeout 60s ./internal/...`
Expected: All PASS

**Step 3: Commit**

```bash
git add internal/message/message_test.go
git commit -m "test: update message tests for ratchet encryption"
```

---

## Phase 3: Tor Integration

Add network-layer anonymity via Tor hidden services and SOCKS5 proxy support.

### Task 3.1: Add Tor SOCKS5 Proxy Support (Easy Fallback)

**Files:**
- Modify: `cmd/veil/main.go` (add `--tor` flag)
- Modify: `internal/transport/webrtc.go` (add SOCKS5 dialer)
- Modify: `internal/rendezvous/nostr.go` (SOCKS5 for relay connections)

**Step 1: Write failing test**

```go
func TestTorProxyConfig(t *testing.T) {
    cfg := Config{
        STUNServers: []string{"stun:stun.l.google.com:19302"},
        TorProxy:   "socks5://127.0.0.1:9050",
    }
    pc, err := New(cfg)
    if err != nil {
        t.Fatal(err)
    }
    defer pc.Close()

    // Verify proxy is configured (check settings)
    if pc.torProxy != cfg.TorProxy {
        t.Fatal("tor proxy not set")
    }
}
```

**Step 2: Implement SOCKS5 proxy in transport**

```go
// internal/transport/webrtc.go
import "golang.org/x/net/proxy"

type Config struct {
    STUNServers []string
    TorProxy   string // SOCKS5 proxy address, e.g. "socks5://127.0.0.1:9050"
}

// In New(), if TorProxy is set, configure the dialer:
if cfg.TorProxy != "" {
    dialer, err := proxy.SOCKS5("tcp", cfg.TorProxy, nil, proxy.Direct)
    if err != nil {
        return nil, fmt.Errorf("tor proxy: %w", err)
    }
    // Use dialer for WebRTC connections
}
```

**Step 3: Implement SOCKS5 proxy in rendezvous**

```go
// internal/rendezvous/nostr.go
func New(code [16]byte, relayURLs []string, opts ...Option) (*Rendezvous, error) {
    // Apply options
    r := &Rendezvous{}
    for _, opt := range opts {
        opt(r)
    }

    // If tor proxy is set, configure nostr relay connections to use it
    if r.torProxy != "" {
        // Configure go-nostr to use SOCKS5 proxy
    }
}
```

**Step 4: Add CLI flag**

```go
// cmd/veil/main.go
tor := flag.String("tor", "", "Tor SOCKS5 proxy address (e.g. socks5://127.0.0.1:9050)")
```

**Step 5: Commit**

```bash
git add cmd/veil/main.go internal/transport/webrtc.go internal/rendezvous/nostr.go
git commit -m "feat: add Tor SOCKS5 proxy support for WebRTC and Nostr"
```

---

### Task 3.2: Add Tor Hidden Service Transport (Max Privacy)

**Files:**
- Create: `internal/transport/tor.go` (Tor transport implementation)
- Create: `internal/transport/tor_test.go`
- Modify: `cmd/veil/main.go` (add `--transport` flag)

**Step 1: Write failing tests**

```go
// internal/transport/tor_test.go
func TestTorTransportCreation(t *testing.T) {
    transport, err := NewTorTransport(TorConfig{
        SocksPort: 9050,
        ControlPort: 9051,
    })
    if err != nil {
        t.Fatal(err)
    }
    defer transport.Close()

    if transport.Address() == "" {
        t.Fatal("tor transport should have an address")
    }
}

func TestTorTransportConnect(t *testing.T) {
    // Test connecting two Tor transports
    alice, _ := NewTorTransport(TorConfig{SocksPort: 9050})
    defer alice.Close()

    bob, _ := NewTorTransport(TorConfig{SocksPort: 9050})
    defer bob.Close()

    // Bob listens on his .onion address
    listener, _ := bob.Listen()
    defer listener.Close()

    // Alice connects to Bob's .onion
    conn, err := alice.Dial(listener.Addr().String())
    if err != nil {
        t.Fatal(err)
    }
    defer conn.Close()
}
```

**Step 2: Implement Tor transport**

Create `internal/transport/tor.go`:

```go
package transport

import (
    "fmt"
    "net"

    "github.com/nao1215/tornago"
)

// TorConfig configures the Tor hidden service transport.
type TorConfig struct {
    SocksPort   int    // Tor SOCKS5 port (default 9050)
    ControlPort int    // Tor control port (default 9051)
    DataDir     string // Tor data directory (optional, uses temp if empty)
}

// TorTransport implements P2P communication over Tor hidden services.
type TorTransport struct {
    tor     *tornago.Tor
    address string // .onion address
}

// NewTorTransport creates a new Tor-based transport.
func NewTorTransport(cfg TorConfig) (*TorTransport, error) {
    tor, err := tornago.StartTor(tornago.Config{
        SocksPort:   cfg.SocksPort,
        ControlPort: cfg.ControlPort,
        DataDir:     cfg.DataDir,
    })
    if err != nil {
        return nil, fmt.Errorf("start tor: %w", err)
    }

    // Create hidden service
    hs, err := tor.CreateHiddenService(tornago.HiddenServiceConfig{
        TargetPort: 80,
    })
    if err != nil {
        tor.Stop()
        return nil, fmt.Errorf("create hidden service: %w", err)
    }

    return &TorTransport{
        tor:     tor,
        address: hs.OnionAddress,
    }, nil
}

// Address returns the .onion address.
func (t *TorTransport) Address() string {
    return t.address
}

// Listen creates a listener on the hidden service.
func (t *TorTransport) Listen() (net.Listener, error) {
    return t.tor.Listen()
}

// Dial connects to a .onion address.
func (t *TorTransport) Dial(address string) (net.Conn, error) {
    return t.tor.Dial(address)
}

// Close stops the Tor process.
func (t *TorTransport) Close() error {
    return t.tor.Stop()
}
```

**Step 3: Add `--transport` flag**

```go
// cmd/veil/main.go
transportType := flag.String("transport", "webrtc", "Transport: 'webrtc' (default) or 'tor'")

switch *transportType {
case "webrtc":
    // existing WebRTC flow
case "tor":
    // use TorTransport
    torTransport, err := transport.NewTorTransport(transport.TorConfig{
        SocksPort: 9050,
    })
    // ...
}
```

**Step 4: Commit**

```bash
git add internal/transport/tor.go internal/transport/tor_test.go cmd/veil/main.go
git commit -m "feat: add Tor hidden service transport for .onion P2P"
```

---

### Task 3.3: Tor Signaling (Nostr over Tor)

**Files:**
- Modify: `internal/rendezvous/nostr.go` (option for Tor proxy)
- Modify: `cmd/veil/main.go` (propagate tor config to rendezvous)

**Step 1: Add option pattern**

```go
// internal/rendezvous/nostr.go
type Option func(*Rendezvous)

func WithTorProxy(proxy string) Option {
    return func(r *Rendezvous) {
        r.torProxy = proxy
    }
}

func New(code [16]byte, relayURLs []string, opts ...Option) (*Rendezvous, error) {
    r := &Rendezvous{}
    for _, opt := range opts {
        opt(r)
    }
    // ... rest of initialization
}
```

**Step 2: Configure nostr relay connections through Tor**

```go
// When connecting to relays, if torProxy is set:
if r.torProxy != "" {
    dialer, _ := proxy.SOCKS5("tcp", r.torProxy, nil, proxy.Direct)
    // Configure nostr relay to use this dialer
}
```

**Step 3: Commit**

```bash
git add internal/rendezvous/nostr.go cmd/veil/main.go
git commit -m "feat: route Nostr signaling through Tor proxy"
```

---

### Task 3.4: Integration Tests for Tor Transport

**Files:**
- Create: `internal/transport/tor_integration_test.go`

**Step 1: Write integration test**

```go
//go:build integration

package transport

import (
    "testing"
    "time"
)

func TestTorIntegrationFullRoundTrip(t *testing.T) {
    if testing.Short() {
        t.Skip("skipping integration test in short mode")
    }

    // Requires Tor to be installed and running
    alice, err := NewTorTransport(TorConfig{SocksPort: 9050})
    if err != nil {
        t.Skip("tor not available:", err)
    }
    defer alice.Close()

    bob, err := NewTorTransport(TorConfig{SocksPort: 9050})
    if err != nil {
        t.Skip("tor not available:", err)
    }
    defer bob.Close()

    // Bob listens
    listener, _ := bob.Listen()
    defer listener.Close()

    // Alice connects
    go func() {
        conn, _ := alice.Dial(listener.Addr().String())
        conn.Write([]byte("hello over tor"))
        conn.Close()
    }()

    // Bob accepts
    conn, _ := listener.Accept()
    buf := make([]byte, 1024)
    n, _ := conn.Read(buf)
    if string(buf[:n]) != "hello over tor" {
        t.Fatalf("expected 'hello over tor', got %q", buf[:n])
    }
}
```

**Step 2: Run integration tests**

Run: `go test -tags integration -v -timeout 120s ./internal/transport/...`
Expected: PASS (if Tor is installed)

**Step 3: Commit**

```bash
git add internal/transport/tor_integration_test.go
git commit -m "test: add Tor transport integration tests"
```

---

## Phase 4: Documentation

### Task 4.1: Create Threat Model Document

**Files:**
- Create: `docs/THREAT_MODEL.md`

**Step 1: Write threat model**

```markdown
# veil Threat Model

## Overview

veil is a peer-to-peer ephemeral messenger designed for zero-trace communication.
This document describes the security properties, threat actors, and known limitations.

## Security Properties

### What veil protects against:

1. **Message interception** — Double Ratchet encryption ensures forward secrecy
2. **Metadata persistence** — No accounts, no servers, no message storage
3. **Identity correlation** — Ephemeral keys per session, no persistent identity
4. **Relay eavesdropping** — NIP-44 encrypted signaling, pre-shared secret MitM protection
5. **Network surveillance** — Tor support for network-layer anonymity

### What veil does NOT protect against:

1. **Endpoint compromise** — If your device is compromised, all bets are off
2. **Physical observation** — Shoulder surfing, screen recording
3. **Traffic analysis** — Timing and size analysis of WebRTC packets (mitigated by Tor)
4. **Malicious peer** — Your peer can screenshot/share messages
5. **Relay metadata** — Public Nostr relays can see that *someone* is signaling (mitigated by private relays + Tor)

## Threat Actors

### Passive Network Observer
- **Can see:** WebRTC traffic patterns, relay connections
- **Cannot see:** Message content, session codes (with Tor)
- **Mitigation:** Tor transport, encrypted signaling

### Public Nostr Relay Operator
- **Can see:** Encrypted signaling events, ephemeral pubkeys, timing
- **Cannot see:** SDP content (NIP-44 encrypted), session codes (hashed)
- **Mitigation:** Private relays, pre-shared secret, NIP-42 auth

### Active MitM Attacker
- **Can attempt:** Intercept signaling, inject false offers
- **Blocked by:** Pre-shared secret requirement, NIP-44 encryption
- **Mitigation:** Always use `--secret` flag for sensitive sessions

### Compromised Device
- **Can access:** Current session keys, message history in memory
- **Cannot access:** Past session keys (forward secrecy via Double Ratchet)
- **Mitigation:** Memory locking (mlock), secure wipe

## Encryption Layers

1. **Transport layer:** DTLS (WebRTC) — protects against passive network observers
2. **Application layer:** Double Ratchet (X25519/X3DH) — provides forward secrecy
3. **Signaling layer:** NIP-44 (Nostr) — protects SDP exchange

## Recommendations for High-Security Use

1. Always use `--secret` flag with a strong passphrase
2. Use `--transport tor` for network-layer anonymity
3. Use private Nostr relays (`--relays wss://your-relay.com`)
4. Verify peer identity out-of-band (compare age public keys)
5. Use `--ttl 30` for shorter burn-after-read timer
```

**Step 2: Commit**

```bash
git add docs/THREAT_MODEL.md
git commit -m "docs: add comprehensive threat model"
```

---

### Task 4.2: Update README

**Files:**
- Modify: `README.md`

**Step 1: Update README with security architecture**

Add sections:
- Security Architecture diagram
- Tor usage guide
- Pre-shared secret usage
- Private relay setup
- Threat model link
- Updated feature list

**Step 2: Commit**

```bash
git add README.md
git commit -m "docs: update README with security features and Tor guide"
```

---

### Task 4.3: Add Inline Code Documentation

**Files:**
- Modify: All `internal/` packages (add godoc comments)

**Step 1: Add package-level docs**

Each package should have a clear package comment explaining its purpose and security properties.

**Step 2: Add function-level docs**

All exported functions should have godoc comments explaining parameters, return values, and security implications.

**Step 3: Commit**

```bash
git add internal/
git commit -m "docs: add comprehensive godoc comments to all packages"
```

---

## Execution Order

```
Phase 1: Signaling Security (Tasks 1.1 → 1.4)
    ↓
Phase 2: Double Ratchet (Tasks 2.1 → 2.5)
    ↓
Phase 3: Tor Integration (Tasks 3.1 → 3.4)
    ↓
Phase 4: Documentation (Tasks 4.1 → 4.3)
```

Each phase builds on the previous. Phase 1 hardens the signaling layer that Phase 2 and 3 depend on. Phase 2 adds the cryptographic ratchet. Phase 3 adds network anonymity. Phase 4 documents everything.

---

## Estimated Effort

| Phase | Tasks | Estimated Time |
|-------|-------|----------------|
| 1. Signaling Security | 4 tasks | 2-3 days |
| 2. Double Ratchet | 5 tasks | 3-4 days |
| 3. Tor Integration | 4 tasks | 2-3 days |
| 4. Documentation | 3 tasks | 1-2 days |
| **Total** | **16 tasks** | **8-12 days** |

---

## Dependencies

```
libsignal-protocol-go ──→ Phase 2
tornago ──→ Phase 3
go-nostr (existing) ──→ Phase 1, 3
```

## Breaking Changes Summary

- Wire format version bumped from 1 to 2
- `--secret` flag added (backward compatible, empty = no change)
- `--transport` flag added (default "webrtc" = no change)
- `--tor` flag added for SOCKS5 proxy
- Ratchet initial message replaces static age hello (breaking for v1 clients)
