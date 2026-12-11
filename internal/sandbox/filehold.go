package sandbox

import (
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/core"
)

// fileHold is what the mappings of a file hold of it. A mapping refers to its
// file as Linux's VMA does, so the file's object, and the blocks it takes on
// its filesystem's disk, outlive its last name and descriptor until the last
// mapping goes; a non-host file's content is also kept by its shared backing
// (sharedback.go).
// A mapping made from a description open for writing is a writer of the
// file too (dfile.writer), through that description's mount: a hold of
// mappings made through several mounts is a writer through each.
type fileHold struct {
	release func()
	refs    atomic.Int64
	wmu     sync.Mutex
	unwrite map[writerKey]func()
}

// holdFile is a hold of d's file with refs references, or nil for a file
// opened through no node.
func holdFile(d *dfile, refs int64) *fileHold {
	if d.vn == nil {
		return nil
	}
	h := &fileHold{release: core.Hold(d.vn)}
	h.refs.Store(refs)
	h.write(d)
	return h
}

// write makes h a writer of its file through d's mount, if d is a writer
// and h none through that mount yet.
func (h *fileHold) write(d *dfile) {
	k, ok := d.writerKey()
	if !ok {
		return
	}
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if _, ok := h.unwrite[k]; ok {
		return
	}
	if rel := d.writer(); rel != nil {
		if h.unwrite == nil {
			h.unwrite = map[writerKey]func(){}
		}
		h.unwrite[k] = rel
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
	h.unwrite = nil
	h.wmu.Unlock()
	for _, rel := range unwrite {
		rel()
	}
}
