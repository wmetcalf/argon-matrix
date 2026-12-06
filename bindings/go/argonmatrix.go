// Package argonmatrix is a thin cgo wrapper over the argon-matrix C ABI (see ../../include/argon_matrix.h).
//
// Build the native library first:
//
//	cargo build --release --features capi
//
// then build/run with the library discoverable (paths are relative to this file
// via ${SRCDIR}); at run time the shared object must be on the loader path, e.g.
//
//	LD_LIBRARY_PATH=../../target/release go test ./...
package argonmatrix

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../target/release -largon_matrix
#include <stdlib.h>
#include "argon_matrix.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"sync"
	"unsafe"
)

// RuleSet is a compiled set of detection rules. Call Close to release it.
//
// Safe for concurrent use: scans take a read lock and Close a write lock, so the
// native handle cannot be freed while a scan is using it, and Close is idempotent.
type RuleSet struct {
	mu     sync.RWMutex
	handle *C.ArgonMatrixRuleSet
}

// Compile compiles a ruleset from a JSON string.
func Compile(rulesJSON string) (*RuleSet, error) {
	cRules := C.CString(rulesJSON)
	defer C.free(unsafe.Pointer(cRules))

	var cErr *C.char
	handle := C.argon_matrix_compile(cRules, &cErr)
	if handle == nil {
		msg := "argon_matrix_compile failed"
		if cErr != nil {
			msg = C.GoString(cErr)
			C.argon_matrix_string_free(cErr)
		}
		return nil, errors.New(msg)
	}
	rs := &RuleSet{handle: handle}
	// Safety net if the caller forgets Close.
	runtime.SetFinalizer(rs, (*RuleSet).Close)
	return rs, nil
}

// ScanJSON scans a JSON document string and returns the detections as JSON.
func (rs *RuleSet) ScanJSON(docJSON string) (string, error) {
	// Read lock: many scans run concurrently, but Close (write lock) cannot free the
	// handle mid-scan, and the handle can't be nil'd under us.
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if rs.handle == nil {
		return "", errors.New("argon-matrix: RuleSet is closed")
	}
	cDoc := C.CString(docJSON)
	defer C.free(unsafe.Pointer(cDoc))
	out := C.argon_matrix_scan_json(rs.handle, cDoc)
	runtime.KeepAlive(rs) // the finalizer must not run during the C call
	return takeString(out)
}

// ScanBytes scans a raw byte buffer and returns the detections as JSON.
func (rs *RuleSet) ScanBytes(name string, data []byte) (string, error) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	if rs.handle == nil {
		return "", errors.New("argon-matrix: RuleSet is closed")
	}
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	out := C.argon_matrix_scan_bytes(rs.handle, cName, ptr, C.size_t(len(data)))
	runtime.KeepAlive(rs) // keep `data` and `rs` alive across the C call
	return takeString(out)
}

// Close releases the underlying ruleset. Safe to call more than once and concurrent
// with scans: the write lock waits for in-flight scans, so the handle is never freed
// while a scan is using it.
func (rs *RuleSet) Close() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.handle != nil {
		C.argon_matrix_ruleset_free(rs.handle)
		rs.handle = nil
		runtime.SetFinalizer(rs, nil)
	}
}

// takeString copies a argon-matrix-owned C string into Go and frees the original.
func takeString(p *C.char) (string, error) {
	if p == nil {
		return "", errors.New("argon-matrix: scan returned null")
	}
	s := C.GoString(p)
	C.argon_matrix_string_free(p)
	return s, nil
}
