# Repository Guidelines

## Project Overview

**veil** is a P2P ephemeral messenger CLI written in Go. Two peers connect directly via WebRTC, exchange messages and files with double-layer encryption (DTLS + age/X25519), and leave zero trace — no accounts, no persistent storage, no own servers. Signaling uses public Nostr relays.

## Architecture & Data Flow

```
veil send                              veil recv <code>
    │                                      │
    ├─ session.New() → random 16B code     ├─ displayCodeToSessionCode()
    ├─ rendezvous.Connect(Nostr relay)     ├─ rendezvous.Connect(Nostr relay)
    ├─ transport.CreateOffer()             ├─ rendezvous.WaitForOffer()
    ├─ rendezvous.PublishOffer(SDP) ───────┤
    │                                      ├─ transport.SetRemoteDescription("offer", SDP)
    │                                      ├─ transport.CreateAnswer()
    │  rendezvous.WaitForAnswer() ←────────┤─ rendezvous.PublishAnswer(SDP)
    ├─ transport.SetRemoteDescription("answer", SDP)
    │                                      │
    ├─ ICE exchange (bidirectional) ───────┤
    │                                      │
    ├─ WebRTC connected                    ├─ WebRTC connected
    ├─ message.NewHello(age pubkey) ───────┤
    │  ←──────────────────── message.NewHello(peer age pubkey)
    │                                      │
    └─ runChat() [TUI + encrypted msg loop]└─ runChat()
```

**Three-phase flow**: (1) Nostr relay signaling exchanges SDP and ICE candidates, (2) WebRTC ICE establishes the data channel, (3) age-encrypted messages flow over the data channel.

**Double encryption**: WebRTC DTLS at transport layer + age/X25519 at application layer. Every message over the wire is encrypted twice.

**TUI is presentational only**: The bubbletea Model owns the viewport and textarea, receives `DisplayMessage` and status updates via buffered channels, and fires callbacks (`OnSendMessage`, `OnCommand`, `OnQuit`) for user actions. All crypto, transport, and I/O runs in goroutines outside the bubbletea update loop.

## Key Directories

| Directory | Purpose |
|-----------|---------|
| `cmd/veil/` | CLI entry point: flag parsing, `send`/`recv` commands, session orchestration |
| `internal/crypto/` | age/X25519 key generation + encryption/decryption + memlock |
| `internal/session/` | Session code generation (16 random bytes → base32 display) + FSM state machine |
| `internal/rendezvous/` | Nostr relay signaling: publish/subscribe SDP and ICE via NIP-44 encrypted kind-1059 events |
| `internal/transport/` | Pion WebRTC wrapper: peer connection, data channel, ICE, STUN |
| `internal/message/` | Application message types, JSON wire format, age encryption wrapper, burn-after-read timer |
| `internal/filetransfer/` | File chunking (16KB), sending, receiving with out-of-order assembly |
| `internal/tui/` | Bubbletea Model, lipgloss styles, slash-command parser |

## Development Commands

```bash
# Build
go build ./...                        # compile all packages
go build -o veil ./cmd/veil           # build binary

# Test (all packages)
go test -count=1 -timeout 60s ./internal/...

# Test (single package)
go test -v -count=1 -timeout 30s ./internal/crypto/...

# Dependencies
go mod tidy                           # after adding/removing imports
go get <package>@latest               # add a dependency

# Cross-compile (Makefile not yet present, use GOOS/GOARCH)
GOOS=linux GOARCH=amd64 go build -o veil-linux ./cmd/veil
```

## Code Conventions & Common Patterns

### Go style
- **Go 1.22+** — uses `crypto/rand`, no CGO
- Standard library `flag` for CLI, no external CLI framework
- All packages are `internal/` — no public Go API
- Build tags: `//go:build !windows` for Unix-specific syscalls (memlock)

### Error handling
- Always wrap errors with `fmt.Errorf("context: %w", err)`
- Package-level functions return `(T, error)` — no panics in library code
- Guard clauses at top: nil checks, empty checks, state validation

### Concurrency
- **Channel-based async delivery**: TUI uses `chan DisplayMessage` and `chan string` buffered at 100
- **Callback pattern**: `OnSendMessage`, `OnCommand`, `OnQuit`, `OnICECandidate`, `OnMessage` — callbacks bridge async layers
- **Mutex for shared state**: `sync.Mutex` on structs with mutable fields (Rendezvous, Receiver, PeerConn)
- **Context propagation**: All network operations accept `context.Context` and respect cancellation
- **Goroutine lifecycle**: Background goroutines (ICE listener, message dispatcher) exit on `ctx.Done()`

### Patterns per package
| Package | Key Pattern |
|---------|-------------|
| `crypto` | Thin wrappers around `filippo.io/age`; all keys ephemeral, never persisted |
| `crypto/memlock` | `unsafe.Slice` + `unix.Mlock` with page alignment; `SecureWipe` zeros before unlock |
| `session` | FSM: `Waiting→Connected→Active→Closed` with forced close (`Any→Closed`) allowed |
| `rendezvous` | Ephemeral Nostr keypair per session; tag = `sha256(sessionCode[:])[:12]` hex; NIP-44 conversation key from ECDH |
| `transport` | `webrtc.NewAPI(webrtc.WithMediaEngine(m))` for pion v4; ICE candidates queued before remote desc set |
| `message` | JSON wire format: `{"v":1,"data":"<base64-ciphertext>"}`; Base64-encoded age ciphertext |
| `filetransfer` | `FileHeader` sets up transfer; `FileChunk` carries 16KB base64 data; receiver assembles by index |
| `tui` | `textarea.Focus()` for cursor blink (not `BlinkSpeed`); `viewport.GotoBottom()` for auto-scroll |

### Naming
- English only for all code, comments, docs, CLI output, UI strings, and error messages
- English code identifiers (functions, types, variables)
- Exported types: PascalCase; unexported: camelCase
- Test functions: `Test<FunctionName>` or `Test<Scenario>`

## Important Files

| File | Role |
|------|------|
| `cmd/veil/main.go` | Entry point, CLI parsing, session lifecycle orchestration |
| `go.mod` | Module `github.com/tuo-username/veil`, Go 1.22+ |
| `internal/crypto/age.go` | `GenerateIdentity`, `Encrypt`, `Decrypt`, `EncryptToPeer`, `DecryptFromPeer` |
| `internal/crypto/memlock.go` | `LockBytes`, `UnlockBytes`, `SecureWipe`, `NewLockedBuffer` |
| `internal/rendezvous/nostr.go` | Nostr relay signaling: `New`, `Connect`, `PublishOffer`, `WaitForAnswer`, etc. |
| `internal/transport/webrtc.go` | Pion wrapper: `New`, `CreateOffer`, `CreateAnswer`, `SetRemoteDescription`, `Send`, `WaitConnected` |
| `internal/message/message.go` | `Message`, `SecureMessage`, `WireMessage` types + encode/encrypt/marshal |
| `internal/message/burn.go` | `BurnTimer` for configurable TTL |
| `internal/tui/model.go` | Bubbletea model with viewport, textarea, callbacks |

## Runtime/Tooling Preferences

- **Runtime**: Go 1.22+ (uses `crypto/rand`, no CGO required)
- **Package manager**: Go modules (`go mod`)
- **No code generation**, no protobuf, no Makefile (yet)
- **Binary output**: single static binary (`go build -o veil ./cmd/veil`)

## Testing & QA

- **Framework**: Standard `testing` package, no external test library
- **Run tests**: `go test -count=1 -timeout 60s ./internal/...`
- **Test coverage**: 53 tests across 6 packages
  - `crypto`: 11 (identity, encrypt/decrypt round-trip, tamper, memlock)
  - `session`: 7 (code generation, state machine transitions, uniqueness)
  - `rendezvous`: 7 (tag derivation, ephemeral keys, close idempotency)
  - `transport`: 6 (construction, STUN config, callbacks, send-before-connect)
  - `message`: 12 (types, encode/decode, encryption round-trip, wire format, burn timer, wrong identity)
  - `filetransfer`: 10 (receiver state machine, out-of-order assembly, size limits, dedup, reset)
- **TUI package** has no tests — bubbletea models require terminal interaction
- **Test conventions**: Use `t.Fatal`/`t.Fatalf` for failures, `t.TempDir()` for temporary files, table-driven tests with `t.Run`
- **No mocks**: Tests use real crypto and real pion API objects (no mock interfaces)
