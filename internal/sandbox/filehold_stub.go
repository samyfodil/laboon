//go:build darwin || windows

package sandbox

// The stub serves the guest's mappings on darwin and Windows: an address space
// holds a host-backed file it maps, shared or private, under a key for it (the
// stub's file id on darwin, the file's maps name on Windows), until the stub
// reports its last mapping of that key gone, it forks, or it ends.

// holdFileLocked has this address space hold d's file for its mappings
// under key. m.mu held.
func (m *memProc) holdFileLocked(key uint64, d *dfile) {
	if h := m.files[key]; h != nil {
		h.write(d)
		return
	}
	if h := holdFile(d, 1); h != nil {
		if m.files == nil {
			m.files = map[uint64]*fileHold{}
		}
		m.files[key] = h
	}
}

// unholdFileLocked takes out key's hold, nil if none, for the caller to drop
// once m.mu is released. m.mu held.
func (m *memProc) unholdFileLocked(key uint64) *fileHold {
	h := m.files[key]
	delete(m.files, key)
	return h
}

// forkFilesLocked gives c, a fork child, the holds of the mappings it
// inherits. m.mu held.
func (m *memProc) forkFilesLocked(c *memProc) {
	for key, h := range m.files {
		h.add(1)
		if c.files == nil {
			c.files = map[uint64]*fileHold{}
		}
		c.files[key] = h
	}
}

// takeFilesLocked takes out every hold, as the address space ends, for the
// caller to drop once m.mu is released. m.mu held.
func (m *memProc) takeFilesLocked() []*fileHold {
	var hs []*fileHold
	for _, h := range m.files {
		hs = append(hs, h)
	}
	m.files = nil
	return hs
}

func dropHolds(hs ...*fileHold) {
	for _, h := range hs {
		if h != nil {
			h.drop(1)
		}
	}
}
