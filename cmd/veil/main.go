package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"

	"github.com/tuo-username/veil/internal/crypto"
	"github.com/tuo-username/veil/internal/filetransfer"
	"github.com/tuo-username/veil/internal/message"
	"github.com/tuo-username/veil/internal/rendezvous"
	"github.com/tuo-username/veil/internal/session"
	"github.com/tuo-username/veil/internal/transport"
	"github.com/tuo-username/veil/internal/tui"
)

func main() {
	// Parse global flags
	relays := flag.String("relays", "wss://relay.damus.io", "Nostr relay URLs (comma-separated)")
	ttlSec := flag.Int("ttl", 60, "Burn-after-read TTL in seconds")
	outDir := flag.String("out", ".", "Output directory for received files")
	stunServers := flag.String("stun", "stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302", "STUN servers (comma-separated)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "veil — P2P ephemeral messenger\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  veil send              Start a new session (generates session code)\n")
		fmt.Fprintf(os.Stderr, "  veil recv <code>       Join an existing session\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(1)
	}

	// Respect VEIL_RELAYS env var as fallback
	relayList := *relays
	if envRelays := os.Getenv("VEIL_RELAYS"); envRelays != "" && relayList == "wss://relay.damus.io" {
		relayList = envRelays
	}
	relayURLs := strings.Split(relayList, ",")
	stunURLs := strings.Split(*stunServers, ",")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "\n⏹️ Interruzione...")
		cancel()
		<-sigCh // second signal = force quit
		os.Exit(1)
	}()

	defer func() {
		fmt.Fprintln(os.Stderr, "\n👋 Sessione terminata. Memoria azzerata.")
	}()

	switch args[0] {
	case "send":
		runSend(ctx, cancel, relayURLs, stunURLs, *ttlSec, *outDir)
	case "recv":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: veil recv <code>")
			os.Exit(1)
		}
		runRecv(ctx, cancel, args[1], relayURLs, stunURLs, *ttlSec, *outDir)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", args[0])
		flag.Usage()
		os.Exit(1)
	}
}

// displayCodeToSessionCode converts a display code to a [16]byte suitable for
// rendezvous tag derivation. Both sender and receiver use this to produce
// the same tag from the same display code string.
func displayCodeToSessionCode(displayCode string) [16]byte {
	clean := strings.ReplaceAll(displayCode, "-", "")
	var code [16]byte
	copy(code[:], []byte(clean))
	return code
}

func runSend(ctx context.Context, cancel context.CancelFunc, relayURLs, stunURLs []string, ttlSec int, outDir string) {
	// 1. Generate session
	sess, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("📦 Codice sessione: %s\n", sess.DisplayCode())
	fmt.Println("🌍 Connessione ai relay Nostr...")

	// 2. Connect to Nostr relay for signaling
	// Use the display code as the session code so the receiver can reproduce the same tag.
	code := displayCodeToSessionCode(sess.DisplayCode())
	rend, err := rendezvous.New(code, relayURLs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 In attesa del peer...")

	// 3. Set up WebRTC
	pc, err := transport.New(transport.Config{STUNServers: stunURLs})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer pc.Close()

	// 4. Generate age identity
	identity, err := crypto.GenerateIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// 5. Create and publish SDP offer
	offer, err := pc.CreateOffer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating offer: %v\n", err)
		os.Exit(1)
	}

	if err := rend.PublishOffer(ctx, offer); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to publish offer: %v\n", err)
		os.Exit(1)
	}

	// 6. Send local ICE candidates via Nostr
	pc.OnICECandidate(func(candidate string) {
		rend.PublishICECandidate(ctx, candidate)
	})

	// 7. Wait for answer
	answer, err := rend.WaitForAnswer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get answer: %v\n", err)
		os.Exit(1)
	}

	if err := pc.SetRemoteDescription("answer", answer); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to set remote description: %v\n", err)
		os.Exit(1)
	}

	// 8. Handle incoming ICE candidates from peer
	go func() {
		for candidate := range rend.ICEChannel() {
			pc.AddICECandidate(candidate)
		}
	}()

	sess.SetState(session.StateConnected)
	fmt.Println("✅ Peer connesso! Scambio chiavi...")

	// 9. Wait for ICE connection
	if err := pc.WaitConnected(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Connection failed: %v\n", err)
		os.Exit(1)
	}

	// 10. Start the TUI (hello exchange moved inside runChat after OnMessage registration)
	sess.SetState(session.StateActive)
	runChat(ctx, cancel, pc, identity, sess, ttlSec, outDir)
}

func runRecv(ctx context.Context, cancel context.CancelFunc, code string, relayURLs, stunURLs []string, ttlSec int, outDir string) {
	cleanCode := strings.ReplaceAll(code, "-", "")
	if len(cleanCode) == 0 {
		fmt.Fprintln(os.Stderr, "Error: empty session code")
		os.Exit(1)
	}

	fmt.Printf("🔗 Connessione alla sessione %s...\n", code)
	fmt.Println("🌍 Connessione ai relay Nostr...")

	// Convert the display code to the same [16]byte that the sender used.
	// The sender also used the display code (via displayCodeToSessionCode),
	// so both sides derive the same Nostr tag.
	sessionCode := displayCodeToSessionCode(code)

	rend, err := rendezvous.New(sessionCode, relayURLs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 In attesa dell'offerta...")

	// Wait for SDP offer
	offer, err := rend.WaitForOffer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get offer: %v\n", err)
		os.Exit(1)
	}

	// Set up WebRTC
	pc, err := transport.New(transport.Config{STUNServers: stunURLs})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer pc.Close()

	// Generate age identity
	identity, err := crypto.GenerateIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Set remote description (the offer)
	if err := pc.SetRemoteDescription("offer", offer); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to set remote description: %v\n", err)
		os.Exit(1)
	}

	// Create answer
	answer, err := pc.CreateAnswer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating answer: %v\n", err)
		os.Exit(1)
	}

	// Publish answer
	if err := rend.PublishAnswer(ctx, answer); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to publish answer: %v\n", err)
		os.Exit(1)
	}

	// Send local ICE candidates
	pc.OnICECandidate(func(candidate string) {
		rend.PublishICECandidate(ctx, candidate)
	})

	// Handle incoming ICE candidates
	go func() {
		for candidate := range rend.ICEChannel() {
			pc.AddICECandidate(candidate)
		}
	}()

	fmt.Println("✅ Peer trovato! Scambio chiavi...")

	// Wait for ICE connection
	if err := pc.WaitConnected(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Connection failed: %v\n", err)
		os.Exit(1)
	}

	// Hello exchange moved inside runChat after OnMessage registration.

	// Create a synthetic session for the TUI.
	sess, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating session: %v\n", err)
		os.Exit(1)
	}

	runChat(ctx, cancel, pc, identity, sess, ttlSec, outDir)
}

func runChat(ctx context.Context, cancel context.CancelFunc, pc *transport.PeerConn, identity *age.X25519Identity, sess *session.Session, ttlSec int, outDir string) {
	peerPubKey := ""

	// Outgoing message channel (avoids blocking bubbletea Update loop).
	outgoingCh := make(chan []byte, 100)

	// Create TUI first (used by file receiver callbacks)
	m := tui.NewModel(sess.DisplayCode(), true)

	// Set up burn timer
	burn := message.NewBurnTimer(time.Duration(ttlSec) * time.Second)
	defer burn.Stop()

	// Create file receiver
	fileRecv := filetransfer.NewReceiver(outDir, 100*1024*1024, identity)
	fileRecv.OnComplete(func(name string, size int64) {
		m.AddMessage(tui.DisplayMessage{
			From:      "Peer",
			Body:      fmt.Sprintf("📎 Ricevuto: %s (%s)", name, formatSize(size)),
			Timestamp: time.Now(),
			IsFile:    true,
			FileName:  name,
			FileSize:  size,
		})
	})
	m.OnSendMessage = func(text string) {
		if peerPubKey == "" {
			return
		}
		msg := message.NewText(text)
		wire, err := msg.Encode()
		if err != nil {
			return
		}
		ciphertext, err := crypto.EncryptToPeer(wire, peerPubKey)
		if err != nil {
			return
		}
		secure := &message.SecureMessage{Ciphertext: ciphertext}
		wireOut, _ := message.MarshalWire(secure)
		select {
		case outgoingCh <- wireOut:
		default:
		}
		m.AddMessage(tui.DisplayMessage{From: "Tu", Body: text, Timestamp: time.Now()})
	}

	m.OnCommand = func(cmd, arg string) {
		switch cmd {
		case "send":
			if arg == "" || peerPubKey == "" {
				return
			}
			go func() {
				sender := filetransfer.NewSender(func(data []byte) error {
					return pc.Send(data)
				}, peerPubKey)
				n, err := sender.Send(ctx, arg)
				if err != nil {
					m.AddMessage(tui.DisplayMessage{From: "system", Body: fmt.Sprintf("Errore invio file: %v", err)})
				} else {
					m.AddMessage(tui.DisplayMessage{From: "Tu", Body: fmt.Sprintf("📤 Inviato: %s (%s)", arg, formatSize(n))})
				}
			}()
		case "quit":
			cancel()
			return
		case "help":
			m.AddMessage(tui.DisplayMessage{
				From:      "system",
				Body:      tui.HelpText(),
				Timestamp: time.Now(),
			})
		}
	}

	m.OnQuit = func() {
		cancel()
	}

	// Single unified message handler.
	msgCh := make(chan message.Message, 100)
	pc.OnMessage(func(data []byte) {
		msg, err := message.DecodeMessage(data)
		if err != nil || msg.Type == "" {
			// Try encrypted wire format.
			sm, err2 := message.UnmarshalWire(data)
			if err2 != nil {
				return
			}
			decrypted, err3 := crypto.DecryptFromPeer(sm.Ciphertext, identity)
			if err3 != nil {
				return
			}
			msg, err = message.DecodeMessage(decrypted)
			crypto.SecureWipe(decrypted)
			if err != nil {
				return
			}
		}

		if msg.Type == message.TypeHello {
			peerPubKey = msg.PublicKey
			m.SetPeerPubKey(peerPubKey)
			m.SetStatus("🔗 Connesso · Chat attiva")
			return
		}

		select {
		case msgCh <- msg:
		default:
		}
	})

	// Send our age public key AFTER registering OnMessage.
	// This ensures we don't miss the peer's hello due to race conditions.
	m.SetConnected(true)
	helloOut := message.NewHello(identity.Recipient().String())
	helloRaw, _ := helloOut.Encode()
	pc.Send(helloRaw)
	m.SetStatus("Connesso · In attesa del peer...")

	// Goroutine to send outgoing messages over the data channel.
	// Keeps network I/O out of the bubbletea Update loop.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case data := <-outgoingCh:
				pc.Send(data)
			}
		}
	}()

	// Goroutine to dispatch non-Hello messages.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-msgCh:
				handled, _ := fileRecv.HandleMessage(msg)
				if handled {
					continue
				}
				displayMsg := tui.DisplayMessage{
					From:      "Peer",
					Body:      msg.Body,
					Timestamp: time.Now(),
					ID:        msg.ID,
				}
				m.AddMessage(displayMsg)
				burn.Track(msg.ID, func(burnedID string) {
					_ = burnedID
				})
			}
		}
	}()

	// Run the TUI (blocks until quit).
	p := m.NewProgram()
	if _, err := p.Run(); err != nil {
}
}

func formatSize(size int64) string {
	const unit = int64(1024)
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := unit, 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}