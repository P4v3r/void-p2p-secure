//go:build !windows

package crypto

import (
	"crypto/rand"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LockBytes locks the underlying pages of b in RAM, preventing the operating
// system from swapping the memory to disk. This protects sensitive data (keys,
// ciphertext) from being written to swap files.
//
// The function handles page alignment internally — b may start or end at
// arbitrary offsets within a page. Returns nil on success.
//
// Note: Requires CAP_IPC_LOCK or appropriate ulimit on Linux. On macOS,
// mlock succeeds without special privileges for reasonable sizes.
func LockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
return mlock(unsafe.Pointer(unsafe.SliceData(b)), len(b))
}

// UnlockBytes unlocks the underlying pages, allowing the operating system
// to swap them again. Typically called after [SecureWipe] has zeroed the memory.
func UnlockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
return munlock(unsafe.Pointer(unsafe.SliceData(b)), len(b))
}

// SecureWipe zeros the buffer and unlocks it. It first overwrites with random
// data (to prevent predictable patterns in memory), then zeros the buffer,
// and finally unlocks the pages. Safe to call on nil or empty slices.
func SecureWipe(b []byte) {
	if len(b) == 0 {
		return
	}
	// Fill with random data first
	rand.Read(b)
	// Overwrite with zeros
	for i := range b {
		b[i] = 0
	}
	// Unlock the pages
	_ = UnlockBytes(b)
}

// NewLockedBuffer allocates a zeroed, mlocked byte slice of the given size.
// The returned slice is pinned in RAM and must be freed with [SecureWipe]
// when no longer needed.
func NewLockedBuffer(size int) ([]byte, error) {
	b := make([]byte, size)
	if err := LockBytes(b); err != nil {
		return nil, err
	}
	return b, nil
}

// mlock locks pages containing the given memory region with page alignment.
func mlock(ptr unsafe.Pointer, n int) error {
	// Get page size at runtime
	ps := unix.Getpagesize()

	// Round start down to page boundary
	start := uintptr(ptr)
	pageStart := start &^ (uintptr(ps) - 1)

	// Round end up to page boundary
	end := start + uintptr(n)
	if (end % uintptr(ps)) != 0 {
		end = (end &^ (uintptr(ps) - 1)) + uintptr(ps)
	}

	// Compute aligned size
	size := int(end - pageStart)
	if size <= 0 {
		return nil
	}

	// Use unsafe.Add to maintain a valid pointer chain from the original ptr,
	// avoiding go vet "possible misuse of unsafe.Pointer" on uintptr arithmetic.
	offset := int(pageStart - start)
	alignedPtr := unsafe.Add(ptr, offset)
	return unix.Mlock(unsafe.Slice((*byte)(alignedPtr), size))
}

// munlock unlocks pages containing the given memory region with page alignment.
func munlock(ptr unsafe.Pointer, n int) error {
	ps := unix.Getpagesize()

	// Round start down to page boundary
	start := uintptr(ptr)
	pageStart := start &^ (uintptr(ps) - 1)

	// Round end up to page boundary
	end := start + uintptr(n)
	if (end % uintptr(ps)) != 0 {
		end = (end &^ (uintptr(ps) - 1)) + uintptr(ps)
	}

	// Compute aligned size
	size := int(end - pageStart)
	if size <= 0 {
		return nil
	}

	// Use unsafe.Add to maintain a valid pointer chain from the original ptr,
	// avoiding go vet "possible misuse of unsafe.Pointer" on uintptr arithmetic.
	offset := int(pageStart - start)
	alignedPtr := unsafe.Add(ptr, offset)
	return unix.Munlock(unsafe.Slice((*byte)(alignedPtr), size))
}