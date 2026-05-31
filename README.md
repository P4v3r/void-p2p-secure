# 🕶️ veil — P2P Ephemeral Messenger CLI

Terminal-based P2P messenger for exchanging messages and files directly, encrypted, and with zero traces.

## Features

- 🔐 **Triple-layer encryption**: Double Ratchet + DTLS + optional Tor
- 🔑 **Pre-shared secret**: MitM protection with shared passphrase
- 🧅 **Tor support**: SOCKS5 proxy or .onion hidden service transport
- 👥 **Direct P2P**: Peer-to-peer WebRTC connection, no intermediate servers
- 🗑️ **Ephemeral**: Messages only in RAM, configurable burn-after-read
- 🚫 **Zero-trace**: No accounts, no disk logs, no history
- 🔗 **No own servers**: Signaling via private or public Nostr relays

## Installation

```bash
go install github.com/P4v3r/void-veil-p2p/cmd/veil@latest
```

Or build from source:

```bash
git clone https://github.com/P4v3r/void-veil-p2p.git
cd void-veil-p2p
go build -o veil ./cmd/veil
```

## Usage

### Start a session (sender)

```bash
veil send
```

Output:
```
📦 Session code: 7A3F-9K2L
🌍 Connecting to Nostr relays...
🔗 Waiting for peer...
```

### Join a session (receiver)

```bash
veil recv 7A3F-9K2L
```

### Pre-Shared Secret (MitM Protection)

Both peers must use the same secret:

```bash
# Sender
veil send --secret "our-secret-password"

# Receiver
veil recv ABCD-EFGH --secret "our-secret-password"
```

### Tor Integration

**SOCKS5 Proxy (Easy):**

```bash
# Route all traffic through Tor SOCKS5 proxy
veil send --tor 127.0.0.1:9050
```

**Hidden Service Transport (Maximum Privacy):**

```bash
# Create .onion P2P connection
veil send --transport tor
veil recv <code> --transport tor
```

### Private Relays

Restrict signaling to specific Nostr pubkeys:

```bash
veil send --allowed-pubkeys "abc123,def456"
```

### Chat commands

- `/send <file>` — Send a file
- `/help` — Show available commands
- `/quit` — End the session
- `/clear` — Clear the screen

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--relays` | `wss://relay.damus.io` | Nostr relays (comma-separated) |
| `--ttl` | `60` | Burn-after-read TTL in seconds |
| `--out` | `.` | Output directory for received files |
| `--stun` | `stun:stun.l.google.com:19302,...` | STUN servers |
| `--secret` | | Pre-shared secret for MitM protection |
| `--tor` | | SOCKS5 proxy address (e.g., 127.0.0.1:9050) |
| `--transport` | `webrtc` | Transport: `webrtc` or `tor` |
| `--allowed-pubkeys` | | Restrict signaling to specific Nostr pubkeys |

### Environment variables

- `VEIL_RELAYS` — Nostr relay fallback

## Security Architecture

veil uses multiple encryption layers for defense in depth:

```
┌─────────────────────────────────────────────┐
│  Application Layer: Double Ratchet (X25519) │  ← Forward secrecy
├─────────────────────────────────────────────┤
│  Transport Layer: DTLS (WebRTC)             │  ← Passive observer protection
├─────────────────────────────────────────────┤
│  Network Layer: Tor (optional)              │  ← IP address protection
└─────────────────────────────────────────────┘
```

- **Double Ratchet** — Signal Protocol's X3DH + Double Ratchet for per-message forward secrecy
- **age/X25519** — File encryption with ephemeral keys
- **NIP-44** — Encrypted Nostr signaling for SDP exchange
- **DTLS** — WebRTC transport encryption

See [THREAT_MODEL.md](docs/THREAT_MODEL.md) for detailed security analysis.

## Security Recommendations

For maximum security:

1. Always use `--secret` with a strong passphrase
2. Use `--transport tor` for network anonymity
3. Use private Nostr relays (`--relays wss://your-relay.com`)
4. Verify peer identity out-of-band
5. Use short TTL (`--ttl 30`) for burn-after-read

## Tech stack

- **Language**: Go 1.22+
- **P2P**: [pion/webrtc](https://github.com/pion/webrtc) with public STUN
- **Signaling**: [Nostr](https://github.com/nbd-wtf/go-nostr) (NIP-44, kind 1059)
- **Encryption**: [filippo.io/age](https://filippo.io/age) + ephemeral X25519
- **TUI**: [bubbletea](https://github.com/charmbracelet/bubbletea)
- **RAM security**: mlock, memory zeroing

## What it's NOT

- ❌ Not a full-featured messaging app (no groups, contacts, notifications)
- ❌ Not a Signal/Telegram replacement
- ✅ A focused tool for secure, temporary, zero-trace exchanges
- ✅ With Tor transport, provides IP anonymity

## License

MIT
