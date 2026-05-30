package main

import (
	"context"
	"encoding/base64"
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
	"github.com/tuo-username/veil/internal/ratchet"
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
	secret := flag.String("secret", "", "Pre-shared secret for relay MitM protection (optional)")
	allowedPubkeys := flag.String("allowed-pubkeys", "", "Comma-separated hex-encoded Nostr public keys allowed for signaling (optional, enables private relay)")
	tor := flag.String("tor", "", "Tor SOCKS5 proxy address (e.g., 127.0.0.1:9050). Routes Nostr and WebRTC traffic through Tor.")
	transportType := flag.String("transport", "webrtc", "Transport type: 'webrtc' (default) or 'tor'")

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
		fmt.Fprintln(os.Stderr, "\n⏹️ Interrupting...")
		cancel()
		<-sigCh // second signal = force quit
		os.Exit(1)
	}()

	defer func() {
		fmt.Fprintln(os.Stderr, "\n👋 Session ended. Memory wiped.")
	}()

	switch args[0] {
	case "send":
		if *transportType == "tor" {
			runSendTor(ctx, cancel, relayURLs, *ttlSec, *outDir, *secret, *allowedPubkeys)
		} else {
			runSend(ctx, cancel, relayURLs, stunURLs, *ttlSec, *outDir, *secret, *allowedPubkeys, *tor)
		}
	case "recv":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Usage: veil recv <code>")
			os.Exit(1)
		}
		if *transportType == "tor" {
			runRecvTor(ctx, cancel, args[1], relayURLs, *ttlSec, *outDir, *secret, *allowedPubkeys)
		} else {
			runRecv(ctx, cancel, args[1], relayURLs, stunURLs, *ttlSec, *outDir, *secret, *allowedPubkeys, *tor)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", args[0])
		flag.Usage()
		os.Exit(1)
	}
}

func runSend(ctx context.Context, cancel context.CancelFunc, relayURLs, stunURLs []string, ttlSec int, outDir string, secret string, allowedPubkeys string, torProxy string) {
	// 1. Generate session
	sess, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("📦 Session code: %s\n", sess.DisplayCode())
	if secret != "" {
		fmt.Println("🔐 Using pre-shared secret for MitM protection")
	}
	fmt.Println("🌍 Connecting to Nostr relays...")

	// 2. Connect to Nostr relay for signaling
	// Derive the rendezvous code from the display code + secret.
	// If a secret is provided, HMAC it in so an attacker with only the
	// display code cannot derive the correct relay tag.
	rendezvousCode := session.DeriveCodeWithSecret(sess.DisplayCode(), secret)
	opts := buildPrivateRelayOpts(allowedPubkeys)
	if torProxy != "" {
		opts = append(opts, rendezvous.WithTorProxy(torProxy))
	}
	rend, err := rendezvous.New(rendezvousCode, relayURLs, opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 Waiting for peer...")

	// 3. Set up WebRTC
	pc, err := transport.New(transport.Config{STUNServers: stunURLs, TorProxy: torProxy})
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
	fmt.Println("✅ Peer connected! Exchanging keys...")

	// 9. Wait for ICE connection
	if err := pc.WaitConnected(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Connection failed: %v\n", err)
		os.Exit(1)
	}

	// 10. Start the TUI (hello exchange moved inside runChat after OnMessage registration)
	sess.SetState(session.StateActive)
	runChat(ctx, cancel, pc, identity, sess, ttlSec, outDir, true)
}

func runRecv(ctx context.Context, cancel context.CancelFunc, code string, relayURLs, stunURLs []string, ttlSec int, outDir string, secret string, allowedPubkeys string, torProxy string) {
	cleanCode := strings.ReplaceAll(code, "-", "")
	if len(cleanCode) == 0 {
		fmt.Fprintln(os.Stderr, "Error: empty session code")
		os.Exit(1)
	}

	fmt.Printf("🔗 Connecting to session %s...\n", code)
	if secret != "" {
		fmt.Println("🔐 Using pre-shared secret for MitM protection")
	}
	fmt.Println("🌍 Connecting to Nostr relays...")

	// Derive the rendezvous code from the display code + secret.
	// Both sender and receiver must use the same DeriveCodeWithSecret call
	// to produce the same rendezvous tag.
	rendezvousCode := session.DeriveCodeWithSecret(code, secret)

	opts := buildPrivateRelayOpts(allowedPubkeys)
	if torProxy != "" {
		opts = append(opts, rendezvous.WithTorProxy(torProxy))
	}
	rend, err := rendezvous.New(rendezvousCode, relayURLs, opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 Waiting for offer...")

	// Wait for SDP offer
	offer, err := rend.WaitForOffer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get offer: %v\n", err)
		os.Exit(1)
	}

	// Set up WebRTC
	pc, err := transport.New(transport.Config{STUNServers: stunURLs, TorProxy: torProxy})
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

	fmt.Println("✅ Peer found! Exchanging keys...")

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

	runChat(ctx, cancel, pc, identity, sess, ttlSec, outDir, false)
}

// buildPrivateRelayOpts builds rendezvous options for private relay filtering.
func buildPrivateRelayOpts(allowedPubkeys string) []rendezvous.Option {
	if allowedPubkeys == "" {
		return nil
	}
	return []rendezvous.Option{
		rendezvous.WithPrivateRelay(rendezvous.PrivateRelayConfig{
			Enabled:    true,
			AllowedPKs: strings.Split(allowedPubkeys, ","),
		}),
	}
}

func runChat(ctx context.Context, cancel context.CancelFunc, pc *transport.PeerConn, identity *age.X25519Identity, sess *session.Session, ttlSec int, outDir string, isInitiator bool) {
	peerPubKey := ""

	// Create ratchet session for forward-secret messaging.
	ratchetSess, err := ratchet.NewSession(sess.DisplayCode())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating ratchet session: %v\n", err)
		os.Exit(1)
	}
	defer ratchetSess.SecureWipe()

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
			Body:      fmt.Sprintf("📎 Received: %s (%s)", name, formatSize(size)),
			Timestamp: time.Now(),
			IsFile:    true,
			FileName:  name,
			FileSize:  size,
		})
	})
	m.OnSendMessage = func(text string) {
		if !ratchetSess.IsReady() {
			m.AddMessage(tui.DisplayMessage{
				From:      "system",
				Body:      "Waiting for secure channel...",
				Timestamp: time.Now(),
			})
			return
		}
		msg := message.NewText(text)
		wire, err := msg.Encode()
		if err != nil {
			return
		}
		ciphertext, err := ratchetSess.Encrypt(wire)
		if err != nil {
			return
		}
		secure := &message.SecureMessage{Ciphertext: ciphertext}
		wireOut, _ := message.MarshalWireRatchet(secure)
		select {
		case outgoingCh <- wireOut:
		default:
		}
		m.AddMessage(tui.DisplayMessage{From: "You", Body: text, Timestamp: time.Now()})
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
					m.AddMessage(tui.DisplayMessage{From: "system", Body: fmt.Sprintf("File send error: %v", err)})
				} else {
					m.AddMessage(tui.DisplayMessage{From: "You", Body: fmt.Sprintf("📤 Sent: %s (%s)", arg, formatSize(n))})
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
			var decrypted []byte
			if sm.UsesRatchet {
				decrypted, err = ratchetSess.Decrypt(sm.Ciphertext)
			} else {
				decrypted, err = crypto.DecryptFromPeer(sm.Ciphertext, identity)
			}
			if err != nil {
				return
			}
			msg, err = message.DecodeMessage(decrypted)
			crypto.SecureWipe(decrypted)
			if err != nil {
				return
			}
		}

		switch msg.Type {
		case message.TypeRatchetKey:
			bundleData, decodeErr := base64.StdEncoding.DecodeString(msg.Body)
			if decodeErr != nil {
				return
			}
			if msg.PublicKey != "" {
				peerPubKey = msg.PublicKey
				m.SetPeerPubKey(peerPubKey)
			}
			if isInitiator {
				if procErr := ratchetSess.ProcessKeyBundle(bundleData); procErr != nil {
					m.AddMessage(tui.DisplayMessage{
						From:      "system",
						Body:      fmt.Sprintf("Ratchet key exchange error: %v", procErr),
						Timestamp: time.Now(),
					})
					return
				}
				m.SetStatus("🔗 Secure channel established")
			} else {
				m.SetStatus("🔗 Keys exchanged · Ready to chat")
			}
			return

		case message.TypeHello:
			peerPubKey = msg.PublicKey
			m.SetPeerPubKey(peerPubKey)
			return
		}

		select {
		case msgCh <- msg:
		default:
		}
	})

	// Send our ratchet key bundle AFTER registering OnMessage.
	// This ensures we don't miss the peer's bundle due to race conditions.
	m.SetConnected(true)
	ratchetBundle, err := ratchetSess.CreateKeyBundle()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating ratchet key bundle: %v\n", err)
		os.Exit(1)
	}
	keyMsg := message.NewRatchetKey(ratchetBundle, identity.Recipient().String())
	keyRaw, _ := keyMsg.Encode()
	pc.Send(keyRaw)
	m.SetStatus("Connected · Exchanging keys...")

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

func runSendTor(ctx context.Context, cancel context.CancelFunc, relayURLs []string, ttlSec int, outDir string, secret string, allowedPubkeys string) {
	// 1. Generate session
	sess, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("📦 Session code: %s\n", sess.DisplayCode())
	if secret != "" {
		fmt.Println("🔐 Using pre-shared secret for MitM protection")
	}
	fmt.Println("🌐 Starting Tor hidden service...")

	// 2. Create Tor transport
	torTransport, err := transport.NewTorTransport(transport.TorConfig{
		StartupTimeout: 120 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer torTransport.Close()

	// 3. Create hidden service listener
	if err := torTransport.Listen(80, 0); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// 4. Wait for onion address
	onionCtx, onionCancel := context.WithTimeout(ctx, 60*time.Second)
	defer onionCancel()

	onionAddr, err := torTransport.WaitForOnionAddress(onionCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("🧅 Onion address: %s\n", onionAddr)
	fmt.Println("🌍 Connecting to Nostr relays...")

	// 5. Connect to Nostr relay for signaling
	rendezvousCode := session.DeriveCodeWithSecret(sess.DisplayCode(), secret)
	opts := buildPrivateRelayOpts(allowedPubkeys)
	rend, err := rendezvous.New(rendezvousCode, relayURLs, opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	// 6. Publish onion address as offer
	if err := rend.PublishOffer(ctx, onionAddr); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to publish offer: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 Waiting for peer...")

	// 7. Wait for answer (peer's onion address)
	_, err = rend.WaitForAnswer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get answer: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("✅ Peer found! Connecting...")

	// 8. Generate age identity
	identity, err := crypto.GenerateIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// 9. Accept connection from peer
	conn, err := torTransport.Accept()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to accept connection: %v\n", err)
		os.Exit(1)
	}

	// 10. Create a PeerConn wrapper for the Tor connection
	// For now, we'll use a simple wrapper that implements the same interface
	// TODO: Create a proper TorPeerConn wrapper
	fmt.Println("✅ Connected via Tor!")

	// Create a synthetic session for the TUI.
	sess2, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating session: %v\n", err)
		os.Exit(1)
	}

	// Run chat with Tor connection
	// Note: This is a simplified version. A full implementation would need
	// a TorPeerConn that wraps net.Conn with the same interface as PeerConn.
	_ = conn
	_ = identity
	_ = sess2
	fmt.Println("⚠️  Tor chat not yet fully implemented. Use WebRTC transport for full functionality.")
}

func runRecvTor(ctx context.Context, cancel context.CancelFunc, code string, relayURLs []string, ttlSec int, outDir string, secret string, allowedPubkeys string) {
	cleanCode := strings.ReplaceAll(code, "-", "")
	if len(cleanCode) == 0 {
		fmt.Fprintln(os.Stderr, "Error: empty session code")
		os.Exit(1)
	}

	fmt.Printf("🔗 Connecting to session %s...\n", code)
	if secret != "" {
		fmt.Println("🔐 Using pre-shared secret for MitM protection")
	}
	fmt.Println("🌐 Starting Tor...")

	// 1. Create Tor transport
	torTransport, err := transport.NewTorTransport(transport.TorConfig{
		StartupTimeout: 120 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer torTransport.Close()

	fmt.Println("🌍 Connecting to Nostr relays...")

	// 2. Connect to Nostr relay for signaling
	rendezvousCode := session.DeriveCodeWithSecret(code, secret)
	opts := buildPrivateRelayOpts(allowedPubkeys)
	rend, err := rendezvous.New(rendezvousCode, relayURLs, opts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer rend.Close()

	if err := rend.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to relay: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("🔗 Waiting for offer...")

	// 3. Wait for SDP offer (which is actually the onion address)
	onionAddr, err := rend.WaitForOffer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get offer: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("🧅 Peer onion address: %s\n", onionAddr)

	// 4. Create our own hidden service
	if err := torTransport.Listen(80, 0); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// 5. Wait for our onion address
	onionCtx, onionCancel := context.WithTimeout(ctx, 60*time.Second)
	defer onionCancel()

	ourOnionAddr, err := torTransport.WaitForOnionAddress(onionCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("🧅 Our onion address: %s\n", ourOnionAddr)

	// 6. Publish our onion address as answer
	if err := rend.PublishAnswer(ctx, ourOnionAddr); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to publish answer: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("✅ Peer found! Connecting...")

	// 7. Generate age identity
	identity, err := crypto.GenerateIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// 8. Connect to peer's onion address
	conn, err := torTransport.Dial(onionAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to connect to peer: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("✅ Connected via Tor!")

	// 9. Create a synthetic session for the TUI.
	sess, err := session.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating session: %v\n", err)
		os.Exit(1)
	}

	// Run chat with Tor connection
	// Note: This is a simplified version. A full implementation would need
	// a TorPeerConn that wraps net.Conn with the same interface as PeerConn.
	_ = conn
	_ = identity
	_ = sess
	fmt.Println("⚠️  Tor chat not yet fully implemented. Use WebRTC transport for full functionality.")
}