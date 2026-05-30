package ratchet

import (
	"github.com/crossle/libsignal-protocol-go/keys/identity"
	"github.com/crossle/libsignal-protocol-go/protocol"
	"github.com/crossle/libsignal-protocol-go/serialize"
	"github.com/crossle/libsignal-protocol-go/state/record"
)

// In-memory store implementations for libsignal-protocol-go. These satisfy
// the store interfaces required by session.Builder and session.Cipher.
// All state is held in Go maps — nothing touches disk.

// ---------------------------------------------------------------------------
// IdentityKeyStore
// ---------------------------------------------------------------------------

type inMemoryIdentityKey struct {
	identityKeyPair     *identity.KeyPair
	localRegistrationID uint32
	trustedKeys         map[string]*identity.Key // keyed by address.Name()
}

func newInMemoryIdentityKey(identityKeyPair *identity.KeyPair, localRegistrationID uint32) *inMemoryIdentityKey {
	return &inMemoryIdentityKey{
		identityKeyPair:     identityKeyPair,
		localRegistrationID: localRegistrationID,
		trustedKeys:         make(map[string]*identity.Key),
	}
}

func (s *inMemoryIdentityKey) GetIdentityKeyPair() *identity.KeyPair {
	return s.identityKeyPair
}

func (s *inMemoryIdentityKey) GetLocalRegistrationId() uint32 {
	return s.localRegistrationID
}

func (s *inMemoryIdentityKey) SaveIdentity(address *protocol.SignalAddress, key *identity.Key) {
	s.trustedKeys[address.Name()] = key
}

func (s *inMemoryIdentityKey) IsTrustedIdentity(address *protocol.SignalAddress, key *identity.Key) bool {
	trusted := s.trustedKeys[address.Name()]
	// First encounter: trust on first use.
	if trusted == nil {
		return true
	}
	return trusted.Fingerprint() == key.Fingerprint()
}

// ---------------------------------------------------------------------------
// PreKeyStore
// ---------------------------------------------------------------------------

type inMemoryPreKey struct {
	store map[uint32]*record.PreKey
}

func newInMemoryPreKey() *inMemoryPreKey {
	return &inMemoryPreKey{store: make(map[uint32]*record.PreKey)}
}

func (s *inMemoryPreKey) LoadPreKey(preKeyID uint32) *record.PreKey {
	return s.store[preKeyID]
}

func (s *inMemoryPreKey) StorePreKey(preKeyID uint32, preKeyRecord *record.PreKey) {
	s.store[preKeyID] = preKeyRecord
}

func (s *inMemoryPreKey) storePreKey(preKeyID uint32, preKeyRecord *record.PreKey) {
	s.store[preKeyID] = preKeyRecord
}

func (s *inMemoryPreKey) ContainsPreKey(preKeyID uint32) bool {
	_, ok := s.store[preKeyID]
	return ok
}

func (s *inMemoryPreKey) RemovePreKey(preKeyID uint32) {
	delete(s.store, preKeyID)
}

// ---------------------------------------------------------------------------
// SignedPreKeyStore
// ---------------------------------------------------------------------------

type inMemorySignedPreKey struct {
	store map[uint32]*record.SignedPreKey
}

func newInMemorySignedPreKey() *inMemorySignedPreKey {
	return &inMemorySignedPreKey{store: make(map[uint32]*record.SignedPreKey)}
}

func (s *inMemorySignedPreKey) LoadSignedPreKey(signedPreKeyID uint32) *record.SignedPreKey {
	return s.store[signedPreKeyID]
}

func (s *inMemorySignedPreKey) LoadSignedPreKeys() []*record.SignedPreKey {
	keys := make([]*record.SignedPreKey, 0, len(s.store))
	for _, k := range s.store {
		keys = append(keys, k)
	}
	return keys
}

func (s *inMemorySignedPreKey) StoreSignedPreKey(signedPreKeyID uint32, rec *record.SignedPreKey) {
	s.store[signedPreKeyID] = rec
}

func (s *inMemorySignedPreKey) storeSignedPreKey(signedPreKeyID uint32, rec *record.SignedPreKey) {
	s.store[signedPreKeyID] = rec
}

func (s *inMemorySignedPreKey) ContainsSignedPreKey(signedPreKeyID uint32) bool {
	_, ok := s.store[signedPreKeyID]
	return ok
}

func (s *inMemorySignedPreKey) RemoveSignedPreKey(signedPreKeyID uint32) {
	delete(s.store, signedPreKeyID)
}

// ---------------------------------------------------------------------------
// SessionStore
// ---------------------------------------------------------------------------

type inMemorySession struct {
	sessions   map[string]*record.Session
	serializer *serialize.Serializer
}

func newInMemorySession(serializer *serialize.Serializer) *inMemorySession {
	return &inMemorySession{
		sessions:   make(map[string]*record.Session),
		serializer: serializer,
	}
}

func sessionKey(address *protocol.SignalAddress) string {
	return address.Name() + ":" + string(rune(address.DeviceID()))
}

func (s *inMemorySession) LoadSession(address *protocol.SignalAddress) *record.Session {
	key := sessionKey(address)
	if sess, ok := s.sessions[key]; ok {
		return sess
	}
	sess := record.NewSession(s.serializer.Session, s.serializer.State)
	s.sessions[key] = sess
	return sess
}

func (s *inMemorySession) GetSubDeviceSessions(name string) []uint32 {
	return nil // single-device model
}

func (s *inMemorySession) StoreSession(address *protocol.SignalAddress, rec *record.Session) {
	s.sessions[sessionKey(address)] = rec
}

func (s *inMemorySession) ContainsSession(address *protocol.SignalAddress) bool {
	_, ok := s.sessions[sessionKey(address)]
	return ok
}

func (s *inMemorySession) DeleteSession(address *protocol.SignalAddress) {
	delete(s.sessions, sessionKey(address))
}

func (s *inMemorySession) DeleteAllSessions() {
	s.sessions = make(map[string]*record.Session)
}
