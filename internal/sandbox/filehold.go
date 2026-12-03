package sandbox

import (
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// fileHold is what the shared mappings of a host-backed file hold of it. A
// mapping refers to its file as Linux's VMA does, so the file's object, and the
// blocks it takes on its filesystem's disk, outlive its last name and
// descriptor until the last mapping goes. A non-host file's mappings hold it
// through its shared backing (sharedback.go) instead.
type fileHold struct {
	release func()
	refs    atomic.Int64
}

// holdFile is a hold of d's file with refs references, or nil for a file
// opened through no node.
func holdFile(d *dfile, refs int64) *fileHold {
	if d.vn == nil {
		return nil
	}
	h := &fileHold{release: core.Hold(d.vn)}
	h.refs.Store(refs)
	return h
}

func (h *fileHold) add(n int64) { h.refs.Add(n) }

// drop lets go of n references, and of the file with the last.
func (h *fileHold) drop(n int64) {
	if h.refs.Add(-n) == 0 {
		h.release()
	}
}
