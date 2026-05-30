package filetransfer

import (
	"context"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"github.com/tuo-username/veil/internal/message"
)

const ChunkSize = 16 * 1024 // 16 KB

// SendFunc is called to send raw bytes over the data channel.
type SendFunc func(data []byte) error

// Sender handles sending files over the encrypted channel.
type Sender struct {
	sendFn    SendFunc
	recipient string // age recipient string for encryption
}

// NewSender creates a file sender.
func NewSender(sendFn SendFunc, recipient string) *Sender {
	return &Sender{
		sendFn:    sendFn,
		recipient: recipient,
	}
}

// Send reads a file and sends it in encrypted chunks.
// Returns the number of bytes sent.
func (s *Sender) Send(ctx context.Context, filePath string) (int64, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return 0, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return 0, fmt.Errorf("failed to stat file: %w", err)
	}

	mimeType := detectMIME(filePath)

	header := message.NewFileHeader(info.Name(), info.Size(), mimeType)
	encryptedHeader, err := message.EncryptMessage(header, s.recipient)
	if err != nil {
		return 0, fmt.Errorf("failed to encrypt header: %w", err)
	}

	wireHeader, err := message.MarshalWire(encryptedHeader)
	if err != nil {
		return 0, fmt.Errorf("failed to marshal header: %w", err)
	}

	if err := s.sendFn(wireHeader); err != nil {
		return 0, fmt.Errorf("failed to send header: %w", err)
	}

	var totalSent int64
	buf := make([]byte, ChunkSize)

	for {
		select {
		case <-ctx.Done():
			return totalSent, ctx.Err()
		default:
		}

		n, readErr := file.Read(buf)
		if n > 0 {
			chunk := message.NewFileChunk(int(totalSent/ChunkSize), int((info.Size()+ChunkSize-1)/ChunkSize), buf[:n])
			encryptedChunk, err := message.EncryptMessage(chunk, s.recipient)
			if err != nil {
				return totalSent, fmt.Errorf("failed to encrypt chunk: %w", err)
			}

			wireChunk, err := message.MarshalWire(encryptedChunk)
			if err != nil {
				return totalSent, fmt.Errorf("failed to marshal chunk: %w", err)
			}

			if err := s.sendFn(wireChunk); err != nil {
				return totalSent, fmt.Errorf("failed to send chunk: %w", err)
			}

			totalSent += int64(n)
		}

		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return totalSent, fmt.Errorf("failed to read file: %w", readErr)
		}
	}

	return totalSent, nil
}

func detectMIME(filePath string) string {
	ext := filepath.Ext(filePath)
	if ext != "" {
		if m := mime.TypeByExtension(ext); m != "" {
			return m
		}
	}
	return "application/octet-stream"
}