# 🕶️ veil — P2P Ephemeral Messenger CLI

Terminal-based P2P messenger for exchanging messages and files directly, encrypted, and with zero traces.

## Features

- 🔐 **Double encryption**: WebRTC DTLS + age/X25519 at the application layer
- 👥 **Direct P2P**: Direct peer-to-peer connection via WebRTC, no intermediate servers
- 🗑️ **Ephemeral**: Messages only in RAM, configurable burn-after-read
- 🚫 **Zero-trace**: No accounts, no disk logs, no history
- 🔗 **No own servers**: Signaling via public Nostr relays

## Installation

```bash
go install github.com/tuo-username/veil/cmd/veil@latest
```

Or build from source:

```bash
git clone https://github.com/tuo-username/veil.git
cd veil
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

### Environment variables

- `VEIL_RELAYS` — Nostr relay fallback

## Tech stack

- **Language**: Go 1.22+
- **P2P**: [pion/webrtc](https://github.com/pion/webrtc) with public STUN
- **Signaling**: [Nostr](https://github.com/nbd-wtf/go-nostr) (NIP-44, kind 1059)
- **Encryption**: [filippo.io/age](https://filippo.io/age) + ephemeral X25519
- **TUI**: [bubbletea](https://github.com/charmbracelet/bubbletea)
- **RAM security**: mlock, memory zeroing

## What it's NOT

- ❌ Not a full-featured messaging app (no groups, contacts, notifications)
- ❌ Does not guarantee IP anonymity (the peer sees your public IP)
- ❌ Not a Signal/Telegram replacement
- ✅ A focused tool for secure, temporary, zero-trace exchanges

## License

MIT
