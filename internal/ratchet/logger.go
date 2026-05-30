package ratchet

import (
	"github.com/crossle/libsignal-protocol-go/logger"
)

// silenceLogger implements logger.Loggable but discards all output.
// Registered in init() so the underlying libsignal library doesn't
// spew warnings to stderr during normal operation (e.g. the expected
// "Error deserializing prekey signal message" that occurs when our
// Decrypt method tries PreKeySignalMessage first, then falls back to
// SignalMessage).
type silenceLogger struct{}

func (s *silenceLogger) Debug(_, _ string)   {}
func (s *silenceLogger) Info(_, _ string)    {}
func (s *silenceLogger) Warning(_, _ string) {}
func (s *silenceLogger) Error(_, _ string)   {}
func (s *silenceLogger) Configure(_ string)  {}

func init() {
	var l logger.Loggable = &silenceLogger{}
	logger.Setup(&l)
}
