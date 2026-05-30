package filetransfer

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"filippo.io/age"
	"github.com/tuo-username/veil/internal/message"
)

// Receiver handles receiving files and reassembling them from chunks.
// It tracks active transfer state and writes the complete file to disk
// when all chunks have arrived. Chunks may arrive out of order.
type Receiver struct {
	mu       sync.Mutex
	outDir   string
	maxSize  int64

	// Active transfer state
	active      bool
	fileName    string
	fileSize    int64
	totalChunks    int
	expectedChunks int
	chunks         [][]byte
	received       int

	onComplete func(fileName string, fileSize int64)
	identity   *age.X25519Identity
}

// NewReceiver creates a file receiver that writes to outDir.
// Files exceeding maxSize bytes are rejected. The identity is used for
// age decryption of incoming file messages.
func NewReceiver(outDir string, maxSize int64, identity *age.X25519Identity) *Receiver {
	return &Receiver{
		outDir:   outDir,
		maxSize:  maxSize,
		identity: identity,
	}
}

// HandleMessage processes an incoming message. If it's a [TypeFileHeader]
// or [TypeFileChunk], it processes it accordingly and returns true.
// Returns false for non-file messages. Returns an error if the message
// is a file type but processing fails (e.g. size limit exceeded).
func (r *Receiver) HandleMessage(msg message.Message) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch msg.Type {
	case message.TypeFileHeader:
		if r.active {
			return false, fmt.Errorf("transfer already in progress")
		}

		if msg.FileSize > r.maxSize {
			return true, fmt.Errorf("file size %d exceeds limit %d", msg.FileSize, r.maxSize)
		}

		r.active = true
		r.fileName = msg.FileName
		r.fileSize = msg.FileSize
		r.totalChunks = 0
		r.expectedChunks = 0
		r.chunks = nil
		r.received = 0

		return true, nil

	case message.TypeFileChunk:
		if !r.active {
			return false, fmt.Errorf("no active transfer")
		}

		if msg.ChunkIndex < 0 || msg.ChunkTotal <= 0 || msg.ChunkIndex >= msg.ChunkTotal {
			return true, fmt.Errorf("invalid chunk index %d (expected 0-%d)", msg.ChunkIndex, msg.ChunkTotal-1)
		}

		data, err := base64.StdEncoding.DecodeString(msg.ChunkData)
		if err != nil {
			return true, fmt.Errorf("failed to decode chunk data: %w", err)
		}
		// Ensure chunks slice is allocated with enough capacity
		if r.chunks == nil {
			r.chunks = make([][]byte, msg.ChunkTotal)
			r.expectedChunks = msg.ChunkTotal
		} else if msg.ChunkIndex >= len(r.chunks) {
			newChunks := make([][]byte, msg.ChunkTotal)
			copy(newChunks, r.chunks)
			r.chunks = newChunks
		}

		if r.chunks[msg.ChunkIndex] == nil {
			r.received++
		}
		r.chunks[msg.ChunkIndex] = data

		if r.received == r.expectedChunks {
			if err := r.assembleAndSave(); err != nil {
				return true, err
			}
			if r.onComplete != nil {
				r.onComplete(r.fileName, r.fileSize)
			}
		}

		return true, nil

	default:
		return false, nil
	}
}

// OnComplete registers a callback for when a file is completely received.
func (r *Receiver) OnComplete(cb func(fileName string, fileSize int64)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onComplete = cb
}

// Reset clears the current transfer state (for starting a new file).
func (r *Receiver) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = false
	r.fileName = ""
	r.fileSize = 0
	r.totalChunks = 0
	r.expectedChunks = 0
	r.chunks = nil
	r.received = 0
}

// assembleAndSave writes the received chunks to disk.
func (r *Receiver) assembleAndSave() error {
	outPath := filepath.Join(r.outDir, r.fileName)

	file, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("failed to create file: %w", err)
	}
	defer file.Close()

	for _, chunk := range r.chunks {
		if chunk == nil {
			continue
		}
		if _, err := file.Write(chunk); err != nil {
			return fmt.Errorf("failed to write chunk: %w", err)
		}
	}

	r.active = false
	r.chunks = nil

	return nil
}