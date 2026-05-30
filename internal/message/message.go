// Package message defines the application message types and wire format for veil.
//
// Messages are serialized as JSON and encrypted (via age or Double Ratchet)
// before transmission. The wire format supports versioning for backward compatibility.
//
// # Message Types
//
//   - [TypeHello]: Legacy age public key exchange (hello handshake).
//   - [TypeRatchetKey]: Double Ratchet key bundle exchange.
//   - [TypeText]: Chat messages.
//   - [TypeFileHeader]/[TypeFileChunk]: File transfer protocol.
//   - [TypeSystem]: System notifications.
//
// # Wire Format
//
// On the wire, a message is JSON: {"v":2, "data":"<base64-ciphertext>", ...}
// The ciphertext is an age-encrypted JSON [Message]. Use [MarshalWire] to encode
// and [UnmarshalWire] to decode.
//
// # Encryption Layers
//
// Messages go through two encryption layers:
//
//  1. Application layer: [EncryptMessage] encrypts the JSON message with age/X25519.
//  2. Transport layer: WebRTC DTLS encrypts the wire bytes on the data channel.
//
// For Double Ratchet sessions, the application layer uses the ratchet package instead
// of age, and [MarshalWireRatchet] sets the ratchet flag in the wire message.
package message

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"filippo.io/age"

	"github.com/tuo-username/veil/internal/crypto"
)

// Type represents the kind of message in the veil protocol.
// Each type has a corresponding JSON structure and handling logic.
type Type string

const (
	TypeHello      Type = "hello"       // Legacy age public key exchange (hello handshake).
	TypeText       Type = "text"        // Chat message with body text.
	TypeFileHeader Type = "file_header"  // File transfer header: name, size, MIME type.
	TypeFileChunk  Type = "file_chunk"   // File transfer data chunk with index and total.
	TypeSystem     Type = "system"       // System notification (e.g., peer joined/left).
	TypeRatchetKey Type = "ratchet_key"  // Double Ratchet key bundle exchange.
)

// Message is the plaintext application message structure, serialized to JSON
// before encryption. All fields except Type and Timestamp are optional and
// used only by specific message types.
type Message struct {
	Type      Type   `json:"type"`
	Timestamp int64  `json:"ts"`
	ID        string `json:"id"`
	Body      string `json:"body,omitempty"`

	FileName string `json:"file_name,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
	FileMime string `json:"file_mime,omitempty"`

	ChunkData  string `json:"chunk_data,omitempty"`
	ChunkIndex int    `json:"chunk_index,omitempty"`
	ChunkTotal int    `json:"chunk_total,omitempty"`

	PublicKey string `json:"public_key,omitempty"`
}

// NewText creates a new text message with a random UUID.
func NewText(body string) Message {
	return Message{
		Type:      TypeText,
		Timestamp: time.Now().UnixMilli(),
		ID:        generateUUID(),
		Body:      body,
	}
}

// NewFileHeader creates a file transfer header.
func NewFileHeader(name string, size int64, mime string) Message {
	return Message{
		Type:      TypeFileHeader,
		Timestamp: time.Now().UnixMilli(),
		ID:        generateUUID(),
		FileName:  name,
		FileSize:  size,
		FileMime:  mime,
	}
}

// NewFileChunk creates a file data chunk.
func NewFileChunk(index, total int, data []byte) Message {
	return Message{
		Type:       TypeFileChunk,
		Timestamp:  time.Now().UnixMilli(),
		ID:         generateUUID(),
		ChunkData:  base64.StdEncoding.EncodeToString(data),
		ChunkIndex: index,
		ChunkTotal: total,
	}
}

// NewHello creates the initial key-exchange message.
func NewHello(pubKey string) Message {
	return Message{
		Type:      TypeHello,
		Timestamp: time.Now().UnixMilli(),
		ID:        generateUUID(),
		PublicKey: pubKey,
	}
}

// NewRatchetKey creates a message containing a ratchet key bundle and the
// sender's age public key (used for file transfer encryption).
func NewRatchetKey(bundle []byte, agePubKey string) Message {
	return Message{
		Type:      TypeRatchetKey,
		Timestamp: time.Now().UnixMilli(),
		ID:        generateUUID(),
		Body:      base64.StdEncoding.EncodeToString(bundle),
		PublicKey: agePubKey,
	}
}

// NewSystem creates a system message.
func NewSystem(body string) Message {
	return Message{
		Type:      TypeSystem,
		Timestamp: time.Now().UnixMilli(),
		ID:        generateUUID(),
		Body:      body,
	}
}

// Encode serializes the message to JSON bytes.
func (m Message) Encode() ([]byte, error) {
	return json.Marshal(m)
}

// DecodeMessage deserializes JSON bytes into a Message.
func DecodeMessage(data []byte) (Message, error) {
	var msg Message
	if err := json.Unmarshal(data, &msg); err != nil {
		return Message{}, err
	}
	return msg, nil
}

// SecureMessage holds the encrypted form of a message.
type SecureMessage struct {
	Ciphertext  []byte
	UsesRatchet bool
}

// EncryptMessage encrypts a [Message] for the given age recipient.
// The message is first serialized to JSON, then encrypted with age/X25519.
// The returned [SecureMessage] contains the ciphertext ready for wire marshaling.
func EncryptMessage(msg Message, recipient string) (*SecureMessage, error) {
	plaintext, err := msg.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode message: %w", err)
	}
	ciphertext, err := crypto.EncryptToPeer(plaintext, recipient)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	return &SecureMessage{Ciphertext: ciphertext}, nil
}

// DecryptMessage decrypts a [SecureMessage] using the given age identity.
// Returns the decrypted [Message] or an error if decryption fails.
func DecryptMessage(sm *SecureMessage, id *age.X25519Identity) (Message, error) {
	plaintext, err := crypto.DecryptFromPeer(sm.Ciphertext, id)
	if err != nil {
		return Message{}, fmt.Errorf("decrypt: %w", err)
	}
	return DecodeMessage(plaintext)
}

// CurrentWireVersion is the current wire format version. Version 1 is
// accepted for backward compatibility; version 2 adds the uses-secret flag.
const CurrentWireVersion = 2

// WireMessage is the on-the-wire JSON envelope for encrypted messages.
// Fields:
//   - v: wire format version (1 or 2).
//   - data: base64-encoded ciphertext (age-encrypted or ratchet-encrypted [Message]).
//   - s: true if the session uses a pre-shared secret (MitM protection).
//   - r: true if encrypted with Double Ratchet instead of age.
type WireMessage struct {
	Version    int    `json:"v"`
	Data       string `json:"data"`
	UsesSecret  bool   `json:"s,omitempty"` // true if session uses pre-shared secret
	UsesRatchet bool   `json:"r,omitempty"` // true if encrypted with Double Ratchet
}

// MarshalWireOption holds optional fields for wire message marshaling.
type MarshalWireOption struct {
	UsesSecret bool
}

// MarshalWire encodes a [SecureMessage] to wire format JSON (v2, no secret flag).
// Use [MarshalWireWithOption] if the session uses a pre-shared secret.
func MarshalWire(sm *SecureMessage) ([]byte, error) {
	wm := WireMessage{
		Version: CurrentWireVersion,
		Data:    base64.StdEncoding.EncodeToString(sm.Ciphertext),
	}
	return json.Marshal(wm)
}

// MarshalWireWithOption marshals a [SecureMessage] into wire format JSON with options.
// Set opts.UsesSecret to true if the session uses a pre-shared secret for MitM protection.
func MarshalWireWithOption(sm *SecureMessage, opts MarshalWireOption) ([]byte, error) {
	wm := WireMessage{
		Version:    CurrentWireVersion,
		Data:       base64.StdEncoding.EncodeToString(sm.Ciphertext),
		UsesSecret: opts.UsesSecret,
	}
	return json.Marshal(wm)
}

// MarshalWireRatchet encodes a [SecureMessage] to wire format JSON with the
// ratchet flag set ("r":true), indicating Double Ratchet encryption.
func MarshalWireRatchet(sm *SecureMessage) ([]byte, error) {
	wm := WireMessage{
		Version:     CurrentWireVersion,
		Data:        base64.StdEncoding.EncodeToString(sm.Ciphertext),
		UsesRatchet: true,
	}
	return json.Marshal(wm)
}

// UnmarshalWire decodes wire format JSON into a [SecureMessage].
// Rejects non-wire messages (missing version or data fields) and
// versions outside the accepted range (1-2).
func UnmarshalWire(data []byte) (*SecureMessage, error) {
	var wm WireMessage
	if err := json.Unmarshal(data, &wm); err != nil {
		return nil, fmt.Errorf("unmarshal wire: %w", err)
	}
	// Reject non-wire messages: json.Unmarshal silently ignores missing keys,
	// so Version=0 and Data="" for any plain JSON message.
	// Accept version 1 or 2 for backward compatibility.
	if wm.Version < 1 || wm.Version > 2 || wm.Data == "" {
		return nil, fmt.Errorf("not a wire message: version=%d data_len=%d", wm.Version, len(wm.Data))
	}
	ciphertext, err := base64.StdEncoding.DecodeString(wm.Data)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	return &SecureMessage{Ciphertext: ciphertext, UsesRatchet: wm.UsesRatchet}, nil
}

// generateUUID generates a random UUID v4 as a hex string with hyphens.
func generateUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback (should never happen)
		return "00000000-0000-0000-0000-000000000000"
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}