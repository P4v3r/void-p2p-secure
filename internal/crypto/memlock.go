//go:build !windows

package crypto

import (
	"crypto/rand"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LockBytes locks the underlying pages of b in RAM, preventing swap.
// Returns nil on success. On unsupported platforms, returns nil (no-op).
func LockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
return mlock(unsafe.Pointer(unsafe.SliceData(b)), len(b))
}

// UnlockBytes unlocks the underlying pages, allowing swap again.
func UnlockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
return munlock(unsafe.Pointer(unsafe.SliceData(b)), len(b))
}

// SecureWipe zeros the buffer and unlocks it. Safe to call on nil/empty.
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

// NewLockedBuffer allocates a zeroed, mlocked byte slice of given size.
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