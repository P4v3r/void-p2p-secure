# 🕶️ veil — P2P Messenger CLI Effimero

Messenger P2P da terminale per scambiare messaggi e file in modo diretto, cifrato e senza tracce.

## Caratteristiche

- 🔐 **Doppia cifratura**: WebRTC DTLS + age/X25519 applicativo
- 👥 **P2P diretto**: Connessione diretta tra peer via WebRTC, nessun server intermedio
- 🗑️ **Effimero**: Messaggi solo in RAM, burn-after-read configurabile
- 🚫 **Zero-trace**: Nessun account, nessun log su disco, nessuna cronologia
- 🔗 **Nessun server proprio**: Signaling via relay Nostr pubblici

## Installazione

```bash
go install github.com/tuo-username/veil/cmd/veil@latest
```

Oppure compila da sorgente:

```bash
git clone https://github.com/tuo-username/veil.git
cd veil
go build -o veil ./cmd/veil
```

## Utilizzo

### Avviare una sessione (mittente)

```bash
veil send
```

Output:
```
📦 Codice sessione: 7A3F-9K2L
🌍 Connessione ai relay Nostr...
🔗 In attesa del peer...
```

### Unirsi a una sessione (destinatario)

```bash
veil recv 7A3F-9K2L
```

### Comandi nella chat

- `/send <file>` — Invia un file
- `/help` — Mostra i comandi disponibili
- `/quit` — Termina la sessione
- `/clear` — Pulisce lo schermo

## Flag

| Flag | Default | Descrizione |
|------|---------|-------------|
| `--relays` | `wss://relay.damus.io` | Relay Nostr (separati da virgola) |
| `--ttl` | `60` | TTL burn-after-read in secondi |
| `--out` | `.` | Directory per file ricevuti |
| `--stun` | `stun:stun.l.google.com:19302,...` | Server STUN |

### Variabili d'ambiente

- `VEIL_RELAYS` — Relay Nostr (fallback)

## Stack tecnico

- **Linguaggio**: Go 1.22+
- **P2P**: [pion/webrtc](https://github.com/pion/webrtc) con STUN pubblici
- **Signaling**: [Nostr](https://github.com/nbd-wtf/go-nostr) (NIP-44, kind 1059)
- **Crittografia**: [filippo.io/age](https://filippo.io/age) + X25519 effimero
- **TUI**: [bubbletea](https://github.com/charmbracelet/bubbletea)
- **Sicurezza RAM**: mlock, azzeramento memoria

## Cosa NON è

- ❌ Non è un'app di messaggistica completa (niente gruppi, contatti, notifiche)
- ❌ Non garantisce anonimato IP (il peer vede il tuo IP pubblico)
- ❌ Non è un sostituto di Signal/Telegram
- ✅ È uno strumento mirato per scambi sicuri, temporanei e senza tracce

## Licenza

MIT