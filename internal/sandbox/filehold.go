package sandbox

import (
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// fileHold is what the mappings of a host-backed file hold of it. A
// mapping refers to its file as Linux's VMA does, so the file's object, and the
// blocks it takes on its filesystem's disk, outlive its last name and
// descriptor until the last mapping goes. A non-host file's mappings hold it
// through its shared backing (sharedback.go) instead.
// A mapping made from a description open for writing is a writer of the
// file too (dfile.writer).
type fileHold struct {
	release func()
	refs    atomic.Int64
	wmu     sync.Mutex
	unwrite func()
}

// holdFile is a hold of d's file with refs references, or nil for a file
// opened through no node.
func holdFile(d *dfile, refs int64) *fileHold {
	if d.vn == nil {
		return nil
	}
	h := &fileHold{release: core.Hold(d.vn), unwrite: d.writer()}
	h.refs.Store(refs)
	return h
}

// write makes h a writer of its file, if it is none and d is one.
func (h *fileHold) write(d *dfile) {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.unwrite == nil {
		h.unwrite = d.writer()
	}
}

func (h *fileHold) add(n int64) { h.refs.Add(n) }

// drop lets go of n references, and of the file with the last.
func (h *fileHold) drop(n int64) {
	if h.refs.Add(-n) != 0 {
		return
	}
	h.release()
	h.wmu.Lock()
	unwrite := h.unwrite
	h.wmu.Unlock()
	if unwrite != nil {
		unwrite()
	}
}
