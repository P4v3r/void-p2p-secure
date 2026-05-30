package message

import (
	"sync"
	"time"
)

// BurnTimer manages burn-after-read for messages with a configurable TTL.
// When a tracked message's TTL expires, the callback is invoked to remove
// the message from the UI and any local storage.
type BurnTimer struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]*burnEntry
}

type burnEntry struct {
	expiresAt time.Time
	callback  func(string)
	timer     *time.Timer
}

// NewBurnTimer creates a burn timer with the given TTL. Messages tracked
// with [BurnTimer.Track] will be automatically expired after the TTL.
func NewBurnTimer(ttl time.Duration) *BurnTimer {
	return &BurnTimer{
		ttl:     ttl,
		entries: make(map[string]*burnEntry),
	}
}

// Track starts the burn timer for a message ID. When the TTL expires,
// callback is called with the message ID. If the message is already tracked,
// the previous timer is cancelled and replaced.
func (b *BurnTimer) Track(msgID string, callback func(string)) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.Cancel(msgID)

	entry := &burnEntry{
		expiresAt: time.Now().Add(b.ttl),
		callback:  callback,
	}
	entry.timer = time.AfterFunc(b.ttl, func() {
		b.mu.Lock()
		defer b.mu.Unlock()

		if e, ok := b.entries[msgID]; ok && e.timer != nil {
			delete(b.entries, msgID)
			go e.callback(msgID)
		}
	})
	b.entries[msgID] = entry
}

// Cancel cancels the burn timer for a message (e.g., if acknowledged early).
func (b *BurnTimer) Cancel(msgID string) {
	if entry, ok := b.entries[msgID]; ok {
		entry.timer.Stop()
		delete(b.entries, msgID)
	}
}

// Remaining returns the remaining time for a tracked message, 0 if expired or not tracked.
func (b *BurnTimer) Remaining(msgID string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	entry, ok := b.entries[msgID]
	if !ok {
		return 0
	}
	remaining := entry.expiresAt.Sub(time.Now())
	if remaining < 0 {
		return 0
	}
	return remaining
}

// Tracked returns all currently tracked message IDs.
func (b *BurnTimer) Tracked() []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	ids := make([]string, 0, len(b.entries))
	for id := range b.entries {
		ids = append(ids, id)
	}
	return ids
}

// Stop cancels all timers.
func (b *BurnTimer) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()

	for _, entry := range b.entries {
		entry.timer.Stop()
	}
	b.entries = make(map[string]*burnEntry)
}