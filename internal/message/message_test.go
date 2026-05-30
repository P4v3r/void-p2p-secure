package message

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/tuo-username/veil/internal/crypto"
)

func TestNewText(t *testing.T) {
	msg := NewText("hello")
	if msg.Type != TypeText {
		t.Fatal("wrong type")
	}
	if msg.Body != "hello" {
		t.Fatal("wrong body")
	}
	if msg.ID == "" {
		t.Fatal("empty ID")
	}
	if msg.Timestamp == 0 {
		t.Fatal("zero timestamp")
	}
}

func TestNewFileHeader(t *testing.T) {
	msg := NewFileHeader("test.txt", 1024, "text/plain")
	if msg.Type != TypeFileHeader {
		t.Fatal("wrong type")
	}
	if msg.FileName != "test.txt" {
		t.Fatal("wrong filename")
	}
}

func TestNewHello(t *testing.T) {
	msg := NewHello("age1...")
	if msg.Type != TypeHello {
		t.Fatal("wrong type")
	}
	if msg.PublicKey != "age1..." {
		t.Fatal("wrong pubkey")
	}
}

func TestEncodeDecode(t *testing.T) {
	msg := NewText("hello world")
	data, err := msg.Encode()
	if err != nil {
		t.Fatalf("Encode error: %v", err)
	}

	decoded, err := DecodeMessage(data)
	if err != nil {
		t.Fatalf("DecodeMessage error: %v", err)
	}
	if decoded.Type != msg.Type {
		t.Fatal("type mismatch")
	}
	if decoded.Body != msg.Body {
		t.Fatal("body mismatch")
	}
	if decoded.ID != msg.ID {
		t.Fatal("ID mismatch")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}

	original := NewText("secret message")
	recipient := id.Recipient().String()

	sm, err := EncryptMessage(original, recipient)
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}

	decrypted, err := DecryptMessage(sm, id)
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}

	if decrypted.Body != original.Body {
		t.Fatal("body mismatch after round-trip")
	}
	if decrypted.ID != original.ID {
		t.Fatal("ID mismatch after round-trip")
	}
}

func TestWireFormat(t *testing.T) {
	id, _ := crypto.GenerateIdentity()
	original := NewText("wire test")
	recipient := id.Recipient().String()

	sm, _ := EncryptMessage(original, recipient)
	wire, err := MarshalWire(sm)
	if err != nil {
		t.Fatalf("MarshalWire: %v", err)
	}

	sm2, err := UnmarshalWire(wire)
	if err != nil {
		t.Fatalf("UnmarshalWire: %v", err)
	}

	decrypted, _ := DecryptMessage(sm2, id)
	if decrypted.Body != "wire test" {
		t.Fatal("round-trip through wire failed")
	}
}

func TestBurnTimer(t *testing.T) {
	bt := NewBurnTimer(50 * time.Millisecond)
	defer bt.Stop()

	burned := make(chan string, 1)
	bt.Track("msg-1", func(id string) {
		burned <- id
	})

	select {
	case id := <-burned:
		if id != "msg-1" {
			t.Fatalf("wrong ID burned: %s", id)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("burn timer did not fire")
	}
}

func TestBurnTimerCancel(t *testing.T) {
	bt := NewBurnTimer(100 * time.Millisecond)
	defer bt.Stop()

	burned := false
	bt.Track("msg-2", func(id string) {
		burned = true
	})
	bt.Cancel("msg-2")

	time.Sleep(200 * time.Millisecond)
	if burned {
		t.Fatal("canceled timer fired anyway")
	}
}

func TestBurnTimerRemaining(t *testing.T) {
	bt := NewBurnTimer(1 * time.Second)
	defer bt.Stop()

	bt.Track("msg-3", func(id string) {})
	remaining := bt.Remaining("msg-3")
	if remaining <= 0 || remaining > 1*time.Second {
		t.Fatalf("expected ~1s remaining, got %v", remaining)
	}
}

func TestBurnTimerTracked(t *testing.T) {
	bt := NewBurnTimer(1 * time.Second)
	defer bt.Stop()

	bt.Track("a", nil)
	bt.Track("b", nil)

	tracked := bt.Tracked()
	if len(tracked) != 2 {
		t.Fatalf("expected 2 tracked, got %d", len(tracked))
	}
}

func TestWireVersion(t *testing.T) {
	sm := &SecureMessage{Ciphertext: []byte("test")}
	wire, _ := MarshalWire(sm)
	var raw map[string]interface{}
	json.Unmarshal(wire, &raw)
	if v, ok := raw["v"]; !ok || v != float64(2) {
		t.Fatal("wire version should be 2")
	}
}

func TestEncryptDecryptWrongIdentity(t *testing.T) {
	id1, _ := crypto.GenerateIdentity()
	id2, _ := crypto.GenerateIdentity()

	msg := NewText("secret")
	sm, _ := EncryptMessage(msg, id1.Recipient().String())

	_, err := DecryptMessage(sm, id2)
	if err == nil {
		t.Fatal("should fail decrypting with wrong identity")
	}
}