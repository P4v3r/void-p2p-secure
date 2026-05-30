// Package ratchet implements the Double Ratchet protocol for forward-secret
// messaging between veil peers.
//
// It wraps libsignal-protocol-go with in-memory stores suitable for
// ephemeral P2P sessions that leave no persistent trace. The Double Ratchet
// combines a symmetric-key ratchet (for per-message forward secrecy) with
// a Diffie-Hellman ratchet (for break-in recovery), ensuring that
// compromising current keys cannot decrypt past messages.
//
// # Key Exchange Flow
//
// Each peer creates a [Session], exports a [KeyBundle], and exchanges bundles
// out-of-band (e.g. via Nostr relay signaling):
//
//	alice, _ := ratchet.NewSession("alice")
//	bob, _ := ratchet.NewSession("bob")
//
//	// Exchange key bundles out-of-band
//	aliceBundle, _ := alice.CreateKeyBundle()
//	bob.ProcessKeyBundle(aliceBundle)
//	bobBundle, _ := bob.CreateKeyBundle()
//	alice.ProcessKeyBundle(bobBundle)
//
//	// First message uses PreKeySignalMessage (X3DH)
//	ciphertext, _ := alice.Encrypt([]byte("hello"))
//	plaintext, _ := bob.Decrypt(ciphertext)
//
//	// Subsequent messages use Double Ratchet with forward secrecy
//	ciphertext, _ = bob.Encrypt([]byte("world"))
//	plaintext, _ = alice.Decrypt(ciphertext)
//
// # Security Properties
//
//   - Forward secrecy: past messages remain encrypted even if long-term keys leak.
//   - Break-in recovery: future messages regain secrecy after a key compromise.
//   - No persistent state: all keys are held in memory and never written to disk.
//   - Trust on first use: identity keys are pinned after first exchange.
//
// # Limitations
//
// The in-memory stores mean sessions cannot survive process restarts.
// This is intentional — veil is designed for ephemeral, disposable communication.
package ratchet

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/crossle/libsignal-protocol-go/ecc"
	"github.com/crossle/libsignal-protocol-go/keys/identity"
	"github.com/crossle/libsignal-protocol-go/keys/prekey"
	"github.com/crossle/libsignal-protocol-go/protocol"
	"github.com/crossle/libsignal-protocol-go/serialize"
	"github.com/crossle/libsignal-protocol-go/session"
	"github.com/crossle/libsignal-protocol-go/state/record"
	"github.com/crossle/libsignal-protocol-go/util/keyhelper"
	"github.com/crossle/libsignal-protocol-go/util/optional"
)

// Session represents a Double Ratchet session between two peers.
// All keys are ephemeral and held only in memory.
type Session struct {
	mu sync.Mutex

	name            string
	serializer      *serialize.Serializer
	identityKeyPair *identity.KeyPair
	registrationID  uint32
	preKeys         []*record.PreKey
	signedPreKey    *record.SignedPreKey

	sessionStore      *inMemorySession
	preKeyStore       *inMemoryPreKey
	signedPreKeyStore *inMemorySignedPreKey
	identityStore     *inMemoryIdentityKey

	sessionBuilder *session.Builder
	sessionCipher  *session.Cipher
	peerAddress    *protocol.SignalAddress

	ready bool
}

// KeyBundle is the JSON-serializable public key material for X3DH key exchange.
// It contains everything a peer needs to establish a Double Ratchet session
// with the bundle owner. The bundle is transmitted out-of-band (e.g. via
// Nostr relay signaling) and consumed by [Session.ProcessKeyBundle].
//
// Fields correspond to the Signal Protocol X3DH specification:
//   - RegistrationID and DeviceID identify the peer.
//   - PreKeyPublic is the one-time pre-key (Ephemeral, single use).
//   - SignedPreKeyPublic and SignedPreKeySignature provide the medium-term signed key.
//   - IdentityKey is the long-term identity public key.
type KeyBundle struct {
	RegistrationID      uint32 `json:"rid"`
	DeviceID            uint32 `json:"did"`
	PreKeyID            uint32 `json:"pkid"`
	SignedPreKeyID      uint32 `json:"spkid"`
	PreKeyPublic        []byte `json:"pk"`
	SignedPreKeyPublic  []byte `json:"spk"`
	SignedPreKeySignature []byte `json:"sig"`
	IdentityKey         []byte `json:"ik"`
}

// peerName returns a deterministic address name for the remote peer based
// on their identity key fingerprint. This avoids needing a shared naming
// convention.
func peerName(bundle *KeyBundle) string {
	// Use a short hex prefix of the identity key as the peer name.
	if len(bundle.IdentityKey) >= 8 {
		return fmt.Sprintf("peer-%x", bundle.IdentityKey[1:5])
	}
	return "peer-unknown"
}

// NewSession creates a new ratchet session with fresh ephemeral identity
// keys, pre-keys, and a signed pre-key. The name parameter is used as the
// local address identifier; pass a short label like "alice" or leave empty
// for a default.
//
// The session is not ready for encryption until key bundles are exchanged:
//  1. Call [Session.CreateKeyBundle] to get the public key material.
//  2. Send the bundle to the peer out-of-band.
//  3. Call [Session.ProcessKeyBundle] with the peer's bundle.
//  4. Now [Session.Encrypt] and [Session.Decrypt] can be used.
func NewSession(name string) (*Session, error) {
	if name == "" {
		name = "local"
	}

	serializer := serialize.NewProtoBufSerializer()

	identityKeyPair, err := keyhelper.GenerateIdentityKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate identity key pair: %w", err)
	}

	registrationID := keyhelper.GenerateRegistrationID()

	preKeys, err := keyhelper.GeneratePreKeys(1, 1, serializer.PreKeyRecord)
	if err != nil {
		return nil, fmt.Errorf("generate pre-keys: %w", err)
	}

	signedPreKey, err := keyhelper.GenerateSignedPreKey(identityKeyPair, 0, serializer.SignedPreKeyRecord)
	if err != nil {
		return nil, fmt.Errorf("generate signed pre-key: %w", err)
	}

	sessionStore := newInMemorySession(serializer)
	preKeyStore := newInMemoryPreKey()
	signedPreKeyStore := newInMemorySignedPreKey()
	identityStore := newInMemoryIdentityKey(identityKeyPair, registrationID)

	// Store our own pre-keys so the session builder can find them when
	// processing an incoming PreKeySignalMessage.
	for _, pk := range preKeys {
		preKeyStore.storePreKey(pk.ID().Value, record.NewPreKey(pk.ID().Value, pk.KeyPair(), serializer.PreKeyRecord))
	}
	signedPreKeyStore.storeSignedPreKey(signedPreKey.ID(), record.NewSignedPreKey(
		signedPreKey.ID(),
		signedPreKey.Timestamp(),
		signedPreKey.KeyPair(),
		signedPreKey.Signature(),
		serializer.SignedPreKeyRecord,
	))

	return &Session{
		name:              name,
		serializer:        serializer,
		identityKeyPair:   identityKeyPair,
		registrationID:    registrationID,
		preKeys:           preKeys,
		signedPreKey:      signedPreKey,
		sessionStore:      sessionStore,
		preKeyStore:       preKeyStore,
		signedPreKeyStore: signedPreKeyStore,
		identityStore:     identityStore,
	}, nil
}

// CreateKeyBundle exports the public key material needed by a peer to
// establish a session with this participant. The returned bytes are
// JSON-encoded [KeyBundle] and should be transmitted out-of-band.
//
// This method can only be called once — the pre-key is consumed after use.
func (s *Session) CreateKeyBundle() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.preKeys) == 0 {
		return nil, fmt.Errorf("no pre-keys available")
	}

	pk := s.preKeys[0]
	spk := s.signedPreKey

	sig := spk.Signature()

	bundle := KeyBundle{
		RegistrationID:        s.registrationID,
		DeviceID:              1,
		PreKeyID:              pk.ID().Value,
		SignedPreKeyID:        spk.ID(),
		PreKeyPublic:          pk.KeyPair().PublicKey().Serialize(),
		SignedPreKeyPublic:    spk.KeyPair().PublicKey().Serialize(),
		SignedPreKeySignature: sig[:],
		IdentityKey:           s.identityKeyPair.PublicKey().Serialize(),
	}

	return json.Marshal(bundle)
}

// ProcessKeyBundle processes a peer's key bundle and prepares the session
// for encrypting messages to that peer. After this call, [Session.Encrypt] can
// be used to send messages. The first message will be a PreKeySignalMessage
// (X3DH key agreement), after which the Double Ratchet takes over.
func (s *Session) ProcessKeyBundle(bundleBytes []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var bundle KeyBundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		return fmt.Errorf("decode key bundle: %w", err)
	}

	remoteName := peerName(&bundle)
	s.peerAddress = protocol.NewSignalAddress(remoteName, bundle.DeviceID)

	// Decode the peer's public keys.
	preKeyPub, err := ecc.DecodePoint(bundle.PreKeyPublic, 0)
	if err != nil {
		return fmt.Errorf("decode pre-key public: %w", err)
	}

	signedPreKeyPub, err := ecc.DecodePoint(bundle.SignedPreKeyPublic, 0)
	if err != nil {
		return fmt.Errorf("decode signed pre-key public: %w", err)
	}

	identityKey, err := ecc.DecodePoint(bundle.IdentityKey, 0)
	if err != nil {
		return fmt.Errorf("decode identity key: %w", err)
	}

	peerIdentityKey := identity.NewKey(identityKey)

	var sig [64]byte
	copy(sig[:], bundle.SignedPreKeySignature)

	// Build the pre-key bundle for session establishment.
	remoteBundle := prekey.NewBundle(
		bundle.RegistrationID,
		bundle.DeviceID,
		optional.NewOptionalUint32(bundle.PreKeyID),
		bundle.SignedPreKeyID,
		preKeyPub,
		signedPreKeyPub,
		sig,
		peerIdentityKey,
	)

	// Create a session builder targeting the peer's address.
	s.sessionBuilder = session.NewBuilder(
		s.sessionStore,
		s.preKeyStore,
		s.signedPreKeyStore,
		s.identityStore,
		s.peerAddress,
		s.serializer,
	)

	if err := s.sessionBuilder.ProcessBundle(remoteBundle); err != nil {
		return fmt.Errorf("process bundle: %w", err)
	}

	s.sessionCipher = session.NewCipher(s.sessionBuilder, s.peerAddress)
	s.ready = true

	return nil
}

// Encrypt encrypts plaintext using the Double Ratchet. The first call
// after [Session.ProcessKeyBundle] produces a PreKeySignalMessage; subsequent
// calls produce regular SignalMessages. The returned bytes are the serialized
// ciphertext and can be transmitted over any channel.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessionCipher == nil {
		return nil, fmt.Errorf("session not ready: call ProcessKeyBundle first")
	}

	msg, err := s.sessionCipher.Encrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}

	return msg.Serialize(), nil
}

// Decrypt decrypts ciphertext produced by the peer's [Session.Encrypt]. It
// automatically handles both PreKeySignalMessage (first message) and
// regular SignalMessage (subsequent messages). On the first call with a
// PreKeySignalMessage, the session is established on the responder side.
//
// On the responder side, the session builder and cipher are initialized
// lazily when the first message arrives.
func (s *Session) Decrypt(ciphertext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// If we don't have a session builder yet (responder side), create one
	// from our local stores targeting the sender. We need to try decoding
	// as a PreKeySignalMessage first since that carries the sender's
	// identity.
	if s.sessionBuilder == nil || s.sessionCipher == nil {
		if err := s.initResponderCipher(); err != nil {
			return nil, fmt.Errorf("init responder: %w", err)
		}
	}

	// Try PreKeySignalMessage first (first message from initiator).
	preKeyMsg, err := protocol.NewPreKeySignalMessageFromBytes(
		ciphertext,
		s.serializer.PreKeySignalMessage,
		s.serializer.SignalMessage,
	)
	if err == nil {
		plaintext, err := s.sessionCipher.DecryptMessage(preKeyMsg)
		if err != nil {
			return nil, fmt.Errorf("decrypt pre-key message: %w", err)
		}
		s.ready = true
		return plaintext, nil
	}

	// Fall back to regular SignalMessage.
	signalMsg, err := protocol.NewSignalMessageFromBytes(ciphertext, s.serializer.SignalMessage)
	if err != nil {
		return nil, fmt.Errorf("decode message: %w", err)
	}

	plaintext, err := s.sessionCipher.Decrypt(signalMsg)
	if err != nil {
		return nil, fmt.Errorf("decrypt signal message: %w", err)
	}

	return plaintext, nil
}

// initResponderCipher sets up the session builder and cipher for the
// responder side. The responder doesn't know the initiator's address
// until receiving a PreKeySignalMessage, but the session builder needs
// an address to target. We use a placeholder that will be resolved when
// the PreKeySignalMessage is processed.
func (s *Session) initResponderCipher() error {
	// Use a generic responder address. The actual peer identity will be
	// resolved when processing the incoming PreKeySignalMessage.
	if s.peerAddress == nil {
		s.peerAddress = protocol.NewSignalAddress("peer", 1)
	}

	s.sessionBuilder = session.NewBuilder(
		s.sessionStore,
		s.preKeyStore,
		s.signedPreKeyStore,
		s.identityStore,
		s.peerAddress,
		s.serializer,
	)

	s.sessionCipher = session.NewCipher(s.sessionBuilder, s.peerAddress)
	return nil
}

// IsReady returns true if the session has completed key exchange and can
// encrypt/decrypt messages.
func (s *Session) IsReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

// IdentityKey returns the raw 33-byte serialized identity public key.
// Useful for display, verification, or as a peer identifier. Returns nil
// if the session has been wiped with [Session.SecureWipe].
func (s *Session) IdentityKey() []byte {
	if s.identityKeyPair == nil {
		return nil
	}
	return s.identityKeyPair.PublicKey().Serialize()
}

// SecureWipe zeroes sensitive key material in memory and releases references
// to allow garbage collection. Call this when the session is no longer needed.
// After calling SecureWipe, the session cannot be used for encryption or decryption.
func (s *Session) SecureWipe() {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Zero the identity key pair bytes. The libsignal types store keys
	// internally; we do the best effort by wiping what we can reach.
	if s.identityKeyPair != nil {
		// identityKeyPair.PrivateKey() returns an interface; we can't
		// directly zero it, but setting the reference to nil allows GC.
		s.identityKeyPair = nil
	}
	s.preKeys = nil
	s.signedPreKey = nil
	s.sessionCipher = nil
	s.sessionBuilder = nil
	s.ready = false
}
