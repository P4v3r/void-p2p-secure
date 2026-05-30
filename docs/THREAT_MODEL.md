# veil Threat Model

## Overview

veil is a peer-to-peer ephemeral messenger designed for zero-trace communication. This document describes the security properties, threat actors, and known limitations.

Last updated: 2026-05-30

## Security Properties

### What veil protects against:

1. **Message interception** — Double Ratchet encryption ensures forward secrecy; compromising current keys cannot decrypt past messages
2. **Metadata persistence** — No accounts, no servers, no message storage; everything is ephemeral
3. **Identity correlation** — Ephemeral keys per session; no persistent identity across sessions
4. **Relay eavesdropping** — NIP-44 encrypted signaling; pre-shared secret MitM protection
5. **Network surveillance** — Tor support for network-layer anonymity
6. **Memory forensics** — mlock prevents sensitive data from being swapped to disk; secure wipe on exit

### What veil does NOT protect against:

1. **Endpoint compromise** — If your device is compromised, all current session data is accessible
2. **Physical observation** — Shoulder surfing, screen recording, camera surveillance
3. **Traffic analysis** — Timing and size analysis of packets (partially mitigated by Tor)
4. **Malicious peer** — Your peer can screenshot, record, or share messages
5. **Relay metadata** — Public Nostr relays can see that *someone* is signaling (mitigated by private relays + Tor)
6. **Denial of service** — Relays or network can block/drop signaling messages

## Threat Actors

### Passive Network Observer
- **Capabilities:** Can see WebRTC traffic patterns, relay connections, timing
- **Cannot see:** Message content, session codes (with Tor)
- **Mitigation:** Tor transport, encrypted signaling, Double Ratchet

### Public Nostr Relay Operator
- **Capabilities:** Can see encrypted signaling events, ephemeral pubkeys, timing, IP addresses
- **Cannot see:** SDP content (NIP-44 encrypted), session codes (hashed), message content
- **Mitigation:** Private relays, pre-shared secret, NIP-42 auth, Tor proxy

### Active MitM Attacker
- **Capabilities:** Can intercept signaling, inject false offers, replay old events
- **Blocked by:** Pre-shared secret requirement, NIP-44 encryption, ephemeral keys
- **Mitigation:** Always use `--secret` flag for sensitive sessions

### Compromised Device
- **Capabilities:** Can access current session keys, message history in memory, screen content
- **Cannot access:** Past session keys (forward secrecy via Double Ratchet), future messages after key rotation
- **Mitigation:** Memory locking (mlock), secure wipe on exit, ephemeral design

### Malicious Peer
- **Capabilities:** Can share, screenshot, or record all messages and files
- **Cannot do:** Decrypt messages from before the session, impersonate you to others
- **Mitigation:** Out-of-band identity verification, burn-after-read timer

## Encryption Layers

veil uses multiple encryption layers:

```
┌─────────────────────────────────────────────┐
│  Application Layer: Double Ratchet (X25519) │  ← Forward secrecy
├─────────────────────────────────────────────┤
│  Transport Layer: DTLS (WebRTC)             │  ← Passive observer protection
├─────────────────────────────────────────────┤
│  Network Layer: Tor (optional)              │  ← IP address protection
└─────────────────────────────────────────────┘
```

### Signaling Layer:
- NIP-44 encryption for SDP exchange
- Pre-shared secret for MitM protection
- NIP-42 relay authentication

## Recommendations for High-Security Use

1. **Always use `--secret`** with a strong, unique passphrase
2. **Use `--transport tor`** for network-layer anonymity
3. **Use private Nostr relays** (`--relays wss://your-relay.com`)
4. **Verify peer identity** out-of-band (compare age public keys shown in TUI)
5. **Use short TTL** (`--ttl 30`) for burn-after-read timer
6. **Avoid public WiFi** without Tor (traffic analysis risk)
7. **Use Tails or Whonix** for maximum anonymity

## Known Limitations

1. **WebRTC metadata leaks** — Without Tor, WebRTC exposes IP addresses to STUN servers
2. **Relay timing** — Public relays can see when signaling occurs (mitigated by Tor)
3. **No perfect forward secrecy for files** — File transfers use age encryption, not Double Ratchet
4. **Single relay dependency** — Signaling uses one relay (no redundancy)
5. **No multi-device support** — Each session is single-device only
6. **No message persistence** — Messages exist only in memory during the session

## Security Auditing

To audit veil's security:

```bash
# Run all tests
go test -count=1 -timeout 60s ./internal/...

# Run go vet for static analysis
go vet ./...

# Check for known vulnerabilities
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

## References

- [Signal Protocol Specification](https://signal.org/docs/specifications/doubleratchet/)
- [NIP-44: Encrypted Direct Messages](https://github.com/nostr-protocol/nips/blob/master/44.md)
- [NIP-42: Relay Authentication](https://github.com/nostr-protocol/nips/blob/master/42.md)
- [age Encryption](https://age-encryption.org/)
- [Tor Project](https://www.torproject.org/)
