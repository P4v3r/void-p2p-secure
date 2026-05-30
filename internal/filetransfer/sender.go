// Package filetransfer handles chunked file transfer over encrypted channels.
//
// Files are split into 16 KB chunks ([ChunkSize]), encrypted individually with
// age, and sent as wire messages. The receiver reassembles chunks out of order
// and writes the complete file to disk.
//
// # Protocol
//
//  1. Sender sends a [TypeFileHeader] message with filename, size, and MIME type.
//  2. Sender sends [TypeFileChunk] messages with chunk index and total count.
//  3. Receiver assembles chunks by index and writes the file when all arrive.
//
// # Usage
//
//	sender := filetransfer.NewSender(sendFn, recipientPubKey)
//	sender.Send(ctx, "/path/to/file.pdf")
//
//	receiver := filetransfer.NewReceiver(outDir, maxSize, identity)
//	receiver.OnComplete(func(name string, size int64) { /* done */ })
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

// ChunkSize is the size of each file transfer chunk in bytes (16 KB).
// Chunks are base64-encoded in the wire message, so the actual wire size
// is approximately 21.3 KB per chunk.
const ChunkSize = 16 * 1024

// SendFunc is called to send raw bytes over the data channel.
// It should block until the data is accepted by the transport.
type SendFunc func(data []byte) error

// Sender handles sending files over the encrypted channel.
// Files are split into [ChunkSize] chunks, each individually encrypted
// with age and sent as wire messages.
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

// Send reads a file at filePath and sends it in encrypted chunks.
// It first sends a [TypeFileHeader] message, then sends [TypeFileChunk]
// messages for each 16 KB chunk. Returns the total number of bytes sent.
//
// The context can be used to cancel the transfer mid-stream.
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