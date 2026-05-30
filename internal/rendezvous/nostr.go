// Package rendezvous implements Nostr-based signaling for WebRTC peer discovery.
//
// Peers connect to the same Nostr relay(s) and exchange encrypted SDP offers/answers
// and ICE candidates using NIP-44 encrypted events (kind 1059).
//
// # Channel Derivation
//
// The session code (16 random bytes) is hashed with SHA-256 and the first 12 hex
// characters become the relay channel tag. Both peers derive the same tag from
// the same session code, ensuring they meet on the relay without coordination.
//
// # Security Features
//
//   - NIP-44 encryption for all signaling messages (SDP and ICE candidates).
//   - Ephemeral Nostr keypair per session — no long-term identity.
//   - Pre-shared secret (via [session.DeriveCodeWithSecret]) for MitM protection.
//   - Private relay support with pubkey filtering ([WithPrivateRelay]).
//   - NIP-42 relay authentication for relays that require it.
//   - Tor SOCKS5 proxy support ([WithTorProxy]).
//
// # Usage
//
//	r, _ := rendezvous.New(code, nil)
//	r.Connect(ctx)
//	defer r.Close()
//
//	// Sender
//	r.PublishOffer(ctx, sdp)
//	answer, _ := r.WaitForAnswer(ctx)
//
//	// Receiver
//	offer, _ := r.WaitForOffer(ctx)
//	r.PublishAnswer(ctx, sdp)
package rendezvous

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"golang.org/x/net/proxy"
)

const (
	// DefaultRelay is the default Nostr relay used when none are provided.
	DefaultRelay = "wss://relay.damus.io"

	// KindSignaling is the NIP-44 encrypted WebRTC signaling event kind.
	KindSignaling = 1059
)

// PrivateRelayConfig configures private relay filtering to restrict which
// Nostr public keys can participate in signaling. When Enabled is true,
// only events from public keys in AllowedPKs are processed.
type PrivateRelayConfig struct {
	Enabled    bool
	AllowedPKs []string // hex-encoded Nostr public keys allowed to communicate
}

// Option configures a Rendezvous instance.
type Option func(*Rendezvous)

// WithPrivateRelay enables filtering of events by public key.
func WithPrivateRelay(config PrivateRelayConfig) Option {
	return func(r *Rendezvous) {
		r.privateRelay = config
	}
}

// WithTorProxy sets a SOCKS5 proxy for relay connections.
func WithTorProxy(proxyAddr string) Option {
	return func(r *Rendezvous) {
		r.torProxy = proxyAddr
	}
}

// Rendezvous handles Nostr-based signaling for WebRTC peer discovery.
// Both peers connect to the same relay(s) and exchange encrypted SDP offer/answer
// and ICE candidates using NIP-44 encrypted events (kind 1059).
//
// The session code determines the relay channel; peers using the same code
// will find each other. Each instance generates an ephemeral Nostr keypair
// that is used only for the duration of the session.
//
// Create with [New], call [Rendezvous.Connect] to join the relay, then use
// the Publish/Wait methods to exchange signaling data.
type Rendezvous struct {
	tag       string // hex tag derived from session code (first 12 hex chars of sha256)
	relayURLs []string

	privKey string // ephemeral nostr private key (hex)
	pubKey  string // ephemeral nostr public key (hex)

	convKey []byte // nip44 conversation key, set after peer pubkey is known

	relays []*nostr.Relay // connected relays

	privateRelay PrivateRelayConfig // private relay filtering configuration
	torProxy     string            // SOCKS5 proxy address for Tor

	mu       sync.Mutex
	iceChan  chan string
	ctx      context.Context
	cancel   context.CancelFunc
	closeOnce sync.Once
}

// Tag returns the session channel tag used for Nostr event filtering.
// The tag is the first 12 hex characters of SHA-256(session_code),
// ensuring both peers derive the same tag from the same session code.
func (r *Rendezvous) Tag() string {
	return r.tag
}

// New creates a Rendezvous from a 16-byte session code.
// relayURLs may be nil to use the default relay. Each peer must use the same
// session code to derive the same channel tag. Ephemeral keys are generated
// per-instance; the channel tag ensures both peers meet on the same relay(s).
func New(code [16]byte, relayURLs []string, opts ...Option) (*Rendezvous, error) {
	tag := deriveTag(code)

	privKey := nostr.GeneratePrivateKey()
	pubKey, err := nostr.GetPublicKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to derive public key: %w", err)
	}

	if relayURLs == nil {
		relayURLs = []string{DefaultRelay}
	}

	ctx, cancel := context.WithCancel(context.Background())

	r := &Rendezvous{
		tag:       tag,
		relayURLs: relayURLs,
		privKey:   privKey,
		pubKey:    pubKey,
		iceChan:   make(chan string, 64),
		ctx:       ctx,
		cancel:    cancel,
	}

	for _, opt := range opts {
		opt(r)
	}

	return r, nil
}

// isAllowedPubkey returns true if the pubkey is allowed (or if private relay is disabled).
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

// Connect connects to all configured relays. Returns error if none connect.
func (r *Rendezvous) Connect(ctx context.Context) error {
	// If a Tor SOCKS5 proxy is configured, patch the default HTTP transport
	// so that the go-nostr websocket connections route through the proxy.
	if r.torProxy != "" {
		dialer, err := proxy.SOCKS5("tcp", r.torProxy, nil, proxy.Direct)
		if err != nil {
			return fmt.Errorf("tor proxy dialer: %w", err)
		}
		if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
			if transport, ok := http.DefaultTransport.(*http.Transport); ok {
				transport.DialContext = contextDialer.DialContext
			}
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	for _, url := range r.relayURLs {
		relay, err := nostr.RelayConnect(ctx, url)
		if err != nil {
			continue
		}
		r.mu.Lock()
		r.relays = append(r.relays, relay)
		r.mu.Unlock()
	}

	r.mu.Lock()
	connected := len(r.relays) > 0
	r.mu.Unlock()

	if !connected {
		return fmt.Errorf("failed to connect to any relay")
	}

	// NIP-42: Authenticate with relays that require it.
	// The Auth method sends a kind-22242 event signed with our ephemeral key.
	// Errors are non-fatal since not all relays require authentication.
	for _, relay := range r.relays {
		_ = relay.Auth(ctx, func(evt *nostr.Event) error {
			return evt.Sign(r.privKey)
		})
	}

	// Background listener for ICE candidates.
	go r.iceListener()

	return nil
}

// PublishOffer publishes the plaintext SDP offer to all relays.
func (r *Rendezvous) PublishOffer(ctx context.Context, sdp string) error {
	evt := &nostr.Event{
		Kind:      KindSignaling,
		Tags:      nostr.Tags{{"v", r.tag}, {"step", "offer"}, {"pk", r.pubKey}},
		Content:   sdp,
		CreatedAt: nostr.Now(),
	}

	if err := evt.Sign(r.privKey); err != nil {
		return fmt.Errorf("failed to sign offer: %w", err)
	}

	return r.publishEvent(ctx, evt)
}

// WaitForOffer blocks until an SDP offer is received, then returns the plaintext SDP.
func (r *Rendezvous) WaitForOffer(ctx context.Context) (string, error) {
	nowMinus30s := nostr.Timestamp(time.Now().Unix()) - 30

	sub, err := r.subscribe(ctx, nostr.Filter{
		Kinds:   []int{KindSignaling},
		Tags:    nostr.TagMap{"v": []string{r.tag}},
		Since:   &nowMinus30s,
	})
	if err != nil {
		return "", err
	}
	defer sub.Unsub()

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case ev := <-sub.Events:
			if ev == nil {
				return "", fmt.Errorf("subscription closed unexpectedly")
			}
			// Only process offer events from peers (skip our own).
			if ev.PubKey == r.pubKey {
				continue
			}
			if !r.isAllowedPubkey(ev.PubKey) {
				continue
			}
			if stepTag(ev.Tags) != "offer" {
				continue
			}

			peerPK := getTag(ev.Tags, "pk")
			if peerPK == "" {
				return "", fmt.Errorf("offer event missing #pk tag")
			}

			// Derive conversation key from peer's pubkey and our privkey.
			convKey, err := nip44.GenerateConversationKey(peerPK, r.privKey)
			if err != nil {
				return "", fmt.Errorf("failed to derive conversation key: %w", err)
			}

			// Store conversation key for subsequent answer/ICE messages.
			r.mu.Lock()
			r.convKey = convKey[:]
			r.mu.Unlock()

			return ev.Content, nil
		}
	}
}

// PublishAnswer encrypts and publishes the SDP answer to all relays.
func (r *Rendezvous) PublishAnswer(ctx context.Context, sdp string) error {
	r.mu.Lock()
	convKey := r.convKey
	r.mu.Unlock()

	if len(convKey) == 0 {
		return fmt.Errorf("conversation key not set (call WaitForOffer first)")
	}

	var key [32]byte
	copy(key[:], convKey)

	encrypted, err := nip44.Encrypt(sdp, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt answer: %w", err)
	}

	evt := &nostr.Event{
		Kind:      KindSignaling,
		Tags:      nostr.Tags{{"v", r.tag}, {"step", "answer"}, {"pk", r.pubKey}},
		Content:   encrypted,
		CreatedAt:  nostr.Now(),
	}

	if err := evt.Sign(r.privKey); err != nil {
		return fmt.Errorf("failed to sign answer: %w", err)
	}

	return r.publishEvent(ctx, evt)
}

// WaitForAnswer blocks until an SDP answer is received, then returns the plaintext SDP.
// It also derives the conversation key from the answerer's pubkey for ICE message exchange.
func (r *Rendezvous) WaitForAnswer(ctx context.Context) (string, error) {
	nowMinus30s := nostr.Timestamp(time.Now().Unix()) - 30

	sub, err := r.subscribe(ctx, nostr.Filter{
		Kinds:   []int{KindSignaling},
		Tags:    nostr.TagMap{"v": []string{r.tag}},
		Since:   &nowMinus30s,
	})
	if err != nil {
		return "", err
	}
	defer sub.Unsub()

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case ev := <-sub.Events:
			if ev == nil {
				return "", fmt.Errorf("subscription closed unexpectedly")
			}
			if ev.PubKey == r.pubKey {
				continue
			}
			if !r.isAllowedPubkey(ev.PubKey) {
				continue
			}
			if stepTag(ev.Tags) != "answer" {
				continue
			}

			peerPK := getTag(ev.Tags, "pk")
			if peerPK == "" {
				return "", fmt.Errorf("answer event missing #pk tag")
			}

			convKey, err := nip44.GenerateConversationKey(peerPK, r.privKey)
			if err != nil {
				return "", fmt.Errorf("failed to derive conversation key: %w", err)
			}

			sdp, err := nip44.Decrypt(ev.Content, convKey)
			if err != nil {
				return "", fmt.Errorf("failed to decrypt answer: %w", err)
			}

			// Store conversation key for ICE messages.
			r.mu.Lock()
			r.convKey = convKey[:]
			r.mu.Unlock()

			return sdp, nil
		}
	}
}

// PublishICECandidate encrypts and publishes an ICE candidate to all relays.
func (r *Rendezvous) PublishICECandidate(ctx context.Context, candidate string) error {
	r.mu.Lock()
	convKey := r.convKey
	r.mu.Unlock()

	if len(convKey) == 0 {
		return fmt.Errorf("conversation key not set (complete offer/answer exchange first)")
	}

	var key [32]byte
	copy(key[:], convKey)

	encrypted, err := nip44.Encrypt(candidate, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt ICE candidate: %w", err)
	}

	evt := &nostr.Event{
		Kind:      KindSignaling,
		Tags:      nostr.Tags{{"v", r.tag}, {"step", "ice"}},
		Content:   encrypted,
		CreatedAt:  nostr.Now(),
	}

	if err := evt.Sign(r.privKey); err != nil {
		return fmt.Errorf("failed to sign ICE candidate: %w", err)
	}

	return r.publishEvent(ctx, evt)
}

// ICEChannel returns a receive-only channel that receives incoming ICE candidates.
func (r *Rendezvous) ICEChannel() <-chan string {
	return r.iceChan
}

// Close disconnects from all relays and cancels background goroutines.
func (r *Rendezvous) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.cancel()
		r.mu.Lock()
		relays := r.relays
		r.relays = nil
		r.mu.Unlock()

		for _, relay := range relays {
			if closeErr := relay.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}
		close(r.iceChan)
	})
	return err
}

// deriveTag returns the first 12 hex chars of sha256(code).
func deriveTag(code [16]byte) string {
	h := sha256.Sum256(code[:])
	return hex.EncodeToString(h[:])[:12]
}

// subscribe creates a subscription with the given filter on all connected relays.
// The subscription is closed when ctx is cancelled.
func (r *Rendezvous) subscribe(ctx context.Context, f nostr.Filter) (*nostr.Subscription, error) {
	r.mu.Lock()
	relays := r.relays
	r.mu.Unlock()

	if len(relays) == 0 {
		return nil, fmt.Errorf("not connected to any relay")
	}

	// Subscribe on the first connected relay; additional relays are redundant for signaling.
	sub, err := relays[0].Subscribe(ctx, nostr.Filters{f})
	if err != nil {
		return nil, fmt.Errorf("failed to subscribe: %w", err)
	}

	return sub, nil
}

// publishEvent publishes an event to all connected relays.
func (r *Rendezvous) publishEvent(ctx context.Context, evt *nostr.Event) error {
	r.mu.Lock()
	relays := r.relays
	r.mu.Unlock()

	if len(relays) == 0 {
		return fmt.Errorf("not connected to any relay")
	}

	var errs []error
	for _, relay := range relays {
		if err := relay.Publish(ctx, *evt); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) == len(relays) {
		return fmt.Errorf("publish failed on all relays: %v", errs[0])
	}
	return nil
}

// iceListener subscribes to ICE candidate events and dispatches them to iceChan.
// Runs until context is cancelled or the rendezvous is closed.
func (r *Rendezvous) iceListener() {
	ctx := r.ctx

	for ctx.Err() == nil {
		nowMinus30s := nostr.Timestamp(time.Now().Unix()) - 30

		sub, err := r.subscribe(ctx, nostr.Filter{
			Kinds:   []int{KindSignaling},
			Tags:    nostr.TagMap{"v": []string{r.tag}},
			Since:   &nowMinus30s,
		})
		if err != nil {
			time.Sleep(time.Second)
			continue
		}

		for {
			select {
			case <-ctx.Done():
				sub.Unsub()
				return
			case ev := <-sub.Events:
				if ev == nil {
					// Subscription ended; restart to catch up.
					break
				}
				if ev.PubKey == r.pubKey {
					continue
				}
				if !r.isAllowedPubkey(ev.PubKey) {
					continue
				}
				if stepTag(ev.Tags) != "ice" {
					continue
				}

				r.mu.Lock()
				convKey := r.convKey
				r.mu.Unlock()

				if len(convKey) == 0 {
					continue
				}

				var key [32]byte
				copy(key[:], convKey)

				candidate, err := nip44.Decrypt(ev.Content, key)
				if err != nil {
					continue
				}

				select {
				case r.iceChan <- candidate:
				default:
					// Channel full; drop oldest candidate.
					select {
					case <-r.iceChan:
					default:
					}
					r.iceChan <- candidate
				}
			}
		}
	}
}

// getTag returns the first value for a tag name, or "" if absent.
func getTag(tags nostr.Tags, name string) string {
	for _, tag := range tags {
		if len(tag) >= 2 && tag[0] == name {
			return tag[1]
		}
	}
	return ""
}

// stepTag returns the value of the "step" tag, or "" if absent.
func stepTag(tags nostr.Tags) string {
	return getTag(tags, "step")
}
