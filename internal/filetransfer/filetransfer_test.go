package filetransfer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tuo-username/veil/internal/message"
)

func TestNewSender(t *testing.T) {
	s := NewSender(nil, "age1...")
	if s == nil {
		t.Fatal("NewSender returned nil")
	}
}

func TestNewReceiver(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)
	if r == nil {
		t.Fatal("NewReceiver returned nil")
	}
}

func TestReceiverHandleNonFileMessage(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)
	msg := message.NewText("hello")
	handled, err := r.HandleMessage(msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if handled {
		t.Fatal("text message should not be handled by receiver")
	}
}

func TestReceiverHandleFileHeader(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)
	msg := message.NewFileHeader("test.txt", 1024, "text/plain")
	handled, err := r.HandleMessage(msg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !handled {
		t.Fatal("file header should be handled")
	}
}

func TestReceiverHandleFileChunk(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)
	header := message.NewFileHeader("test.txt", 5, "text/plain")
	r.HandleMessage(header)

	chunk := message.NewFileChunk(0, 1, []byte("hello"))
	handled, err := r.HandleMessage(chunk)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !handled {
		t.Fatal("file chunk should be handled")
	}
}

func TestReceiverComplete(t *testing.T) {
	tmpDir := t.TempDir()
	r := NewReceiver(tmpDir, 100*1024*1024, nil)

	completed := false
	r.OnComplete(func(name string, size int64) {
		completed = true
	})

	header := message.NewFileHeader("test.txt", 5, "text/plain")
	r.HandleMessage(header)

	chunk := message.NewFileChunk(0, 1, []byte("hello"))
	r.HandleMessage(chunk)

	if !completed {
		t.Fatal("file completion callback not called")
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "test.txt"))
	if err != nil {
		t.Fatalf("cannot read saved file: %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("file content mismatch: got %q", data)
	}
}

func TestReceiverSizeLimit(t *testing.T) {
	r := NewReceiver("/tmp", 10, nil) // 10 byte limit
	msg := message.NewFileHeader("big.txt", 999999, "text/plain")
	_, err := r.HandleMessage(msg)
	if err == nil {
		t.Fatal("should reject file exceeding size limit")
	}
}

func TestReset(t *testing.T) {
	r := NewReceiver("/tmp", 1024, nil)
	msg := message.NewFileHeader("test.txt", 5, "text/plain")
	r.HandleMessage(msg)
	r.Reset()

	msg2 := message.NewFileHeader("other.txt", 10, "text/plain")
	handled, err := r.HandleMessage(msg2)
	if err != nil {
		t.Fatalf("unexpected error after reset: %v", err)
	}
	if !handled {
		t.Fatal("should handle after reset")
	}
}

func TestReceiverMultiChunk(t *testing.T) {
	tmpDir := t.TempDir()
	r := NewReceiver(tmpDir, 100*1024*1024, nil)

	completed := false
	r.OnComplete(func(name string, size int64) {
		completed = true
	})

	// 3 chunks of 5 bytes each = 15 bytes total
	header := message.NewFileHeader("multi.txt", 15, "text/plain")
	r.HandleMessage(header)

	// Send chunks out of order to test indexing
	r.HandleMessage(message.NewFileChunk(1, 3, []byte("XXX")))
	r.HandleMessage(message.NewFileChunk(0, 3, []byte("ABC")))
	r.HandleMessage(message.NewFileChunk(2, 3, []byte("DEF")))

	if !completed {
		t.Fatal("file completion callback not called")
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "multi.txt"))
	if err != nil {
		t.Fatalf("cannot read saved file: %v", err)
	}
	if string(data) != "ABCXXXDEF" {
		t.Fatalf("file content mismatch: got %q, want %q", data, "ABCXXXDEF")
	}
}

func TestReceiverInvalidChunkIndex(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)
	header := message.NewFileHeader("test.txt", 5, "text/plain")
	r.HandleMessage(header)

	// Chunk index out of range
	chunk := message.NewFileChunk(10, 1, []byte("hello"))
	_, err := r.HandleMessage(chunk)
	if err == nil {
		t.Fatal("should reject chunk with invalid index")
	}
}

func TestReceiverNoActiveTransfer(t *testing.T) {
	r := NewReceiver("/tmp", 100*1024*1024, nil)

	// Try to send chunk without header
	chunk := message.NewFileChunk(0, 1, []byte("hello"))
	_, err := r.HandleMessage(chunk)
	if err == nil {
		t.Fatal("should reject chunk when no transfer is active")
	}
}

func TestReceiverDuplicateChunk(t *testing.T) {
	tmpDir := t.TempDir()
	r := NewReceiver(tmpDir, 100*1024*1024, nil)

	r.OnComplete(func(name string, size int64) {})

	header := message.NewFileHeader("test.txt", 5, "text/plain")
	r.HandleMessage(header)

	// Send same chunk twice - second one should overwrite
	r.HandleMessage(message.NewFileChunk(0, 2, []byte("first")))
	r.HandleMessage(message.NewFileChunk(0, 2, []byte("second")))

	// Need second chunk to complete
	r.HandleMessage(message.NewFileChunk(1, 2, []byte("X")))

	data, err := os.ReadFile(filepath.Join(tmpDir, "test.txt"))
	if err != nil {
		t.Fatalf("cannot read saved file: %v", err)
	}
	if string(data) != "secondX" {
		t.Fatalf("duplicate chunk should be overwritten: got %q", data)
	}
}