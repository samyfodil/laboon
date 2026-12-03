package sandbox

import "slices"

// Tracking of a guest address space's MAP_SHARED mappings of non-host files, so
// the per-vnode backing (sharedback.go) can be written back and released once
// nothing maps it any more, rather than living for the whole run.
//
// The kernel owns the real VMAs (the guest is a real process; laboon reads
// /proc/<pid>/maps), so this is a small side table: one entry per shared mapping
// segment, keyed to the backing it maps. Each backing counts its live mapped
// pages across all address spaces; the last page removed evicts it. A mapping's
// pages are reserved under fs.shMu when it is made (sharedBacking), so the count
// can never reach zero while a mapping is being established. A host-backed
// file mapped shared is held the same way, by its mapped pages (fileMap). All
// of these run
// under g.mp.mu, which the mmap/munmap/mremap/fork/execve paths already hold.

// shMap is one MAP_SHARED mapping of a non-host file in an address space.
type shMap struct {
	lo, hi uint64
	off    int64 // the file offset mapped at lo
	sb     *shBacking
	prot   uint64  // the guest's protection of a lazy mapping (pager_linux.go)
	priv   bool    // MAP_PRIVATE: copy-on-write over the backing
	ro     bool    // mapped through a descriptor not open for writing
	st     []uint8 // a lazy mapping's pages: mpClosed, mpRead, mpFull; nil when filled whole
}

// piece is s cut to [lo, hi), which it covers.
func (s shMap) piece(lo, hi uint64) shMap {
	p := s
	p.lo, p.hi, p.off = lo, hi, s.off+int64(lo-s.lo)
	if s.st != nil {
		p.st = s.st[(lo-s.lo)/pageSize : (hi-s.lo)/pageSize]
	}
	return p
}

// addShMap records [lo, hi) as mapping sb, after dropping any shared mapping the
// range replaces (a MAP_FIXED mapping lands on top of what was there). The
// caller has already reserved sb's pages for this mapping.
func (m *memProc) addShMap(lo, hi uint64, off int64, sb *shBacking, fs *dfs) {
	if lo >= hi {
		return
	}
	m.removeShMap(lo, hi, fs)
	m.shMaps = append(m.shMaps, shMap{lo: lo, hi: hi, off: off, sb: sb})
}

// removeShMap drops [lo, hi) from the shared mappings, releasing the pages each
// overlapped mapping loses (splitting one that is only partly covered); a
// backing that loses its last mapped page is written back and released, and a
// host-backed file its last mapped page is let go of.
func (m *memProc) removeShMap(lo, hi uint64, fs *dfs) {
	m.releaseShMaps(m.takeShMaps(lo, hi), fs)
}

// takenMaps are the shared mappings of a range taken out of the table.
type takenMaps struct {
	sh    []shMap
	files []fileMap
}

// takeShMaps takes the parts of the mappings in [lo, hi) out of the table,
// for the caller to release once their range is gone, or put back.
func (m *memProc) takeShMaps(lo, hi uint64) takenMaps {
	var t takenMaps
	if lo >= hi {
		return t
	}
	if len(m.shMaps) > 0 {
		var kept []shMap
		for _, s := range m.shMaps {
			if s.hi <= lo || s.lo >= hi { // no overlap
				kept = append(kept, s)
				continue
			}
			ol, oh := max(lo, s.lo), min(hi, s.hi) // the covered part
			if s.lo < ol {
				kept = append(kept, s.piece(s.lo, ol))
			}
			if oh < s.hi {
				kept = append(kept, s.piece(oh, s.hi))
			}
			t.sh = append(t.sh, s.piece(ol, oh))
		}
		m.shMaps = kept
	}
	if len(m.fileMaps) > 0 {
		var kept []fileMap
		for _, f := range m.fileMaps {
			if f.hi <= lo || f.lo >= hi {
				kept = append(kept, f)
				continue
			}
			ol, oh := max(lo, f.lo), min(hi, f.hi)
			if f.lo < ol {
				kept = append(kept, fileMap{f.lo, ol, f.h})
			}
			if oh < f.hi {
				kept = append(kept, fileMap{oh, f.hi, f.h})
			}
			t.files = append(t.files, fileMap{ol, oh, f.h})
		}
		m.fileMaps = kept
	}
	return t
}

func (t takenMaps) empty() bool { return len(t.sh) == 0 && len(t.files) == 0 }

// putBack returns mappings taken out of the table whose range stayed.
func (m *memProc) putBack(t takenMaps) {
	m.shMaps = append(m.shMaps, t.sh...)
	m.fileMaps = append(m.fileMaps, t.files...)
}

// releaseShMaps lets go of mappings taken out of the table: each backing that
// loses its last mapped page is written back and released.
func (m *memProc) releaseShMaps(t takenMaps, fs *dfs) {
	for _, f := range t.sh {
		f.dropWritable()
		fs.release(f.sb, int64((f.hi-f.lo)/pageSize))
	}
	for _, f := range t.files {
		f.h.drop(int64((f.hi - f.lo) / pageSize))
	}
}

// fileMap is one MAP_SHARED mapping of a host-backed file in an address
// space, holding the file while its pages are mapped.
type fileMap struct {
	lo, hi uint64
	h      *fileHold
}

// addFileMap records [lo, hi) as a mapping holding h by its pages.
func (m *memProc) addFileMap(lo, hi uint64, h *fileHold) {
	m.fileMaps = append(m.fileMaps, fileMap{lo, hi, h})
}

// fileMapAt is the hold of the host-backed file mapped shared at addr, or nil.
func (m *memProc) fileMapAt(addr uint64) *fileHold {
	for _, f := range m.fileMaps {
		if addr >= f.lo && addr < f.hi {
			return f.h
		}
	}
	return nil
}

// shMapAt returns the backing mapped at addr and the file offset there, or nil:
// used by mremap to carry a shared mapping to its new address.
func (m *memProc) shMapAt(addr uint64) (*shBacking, int64) {
	for _, s := range m.shMaps {
		if addr >= s.lo && addr < s.hi {
			return s.sb, s.off + int64(addr-s.lo)
		}
	}
	return nil, 0
}

// dropShMaps releases every shared mapping of this address space (execve's
// teardown and process exit), evicting each backing that nothing else maps.
func (m *memProc) dropShMaps(fs *dfs) {
	files := m.fileMaps
	m.fileMaps = nil
	for _, f := range files {
		f.h.drop(int64((f.hi - f.lo) / pageSize))
	}
	if len(m.shMaps) == 0 {
		return
	}
	freed := m.shMaps
	m.shMaps = nil
	for _, s := range freed {
		s.dropWritable()
		if s.st != nil {
			s.sb.dropUser(m)
		}
		fs.release(s.sb, int64((s.hi-s.lo)/pageSize))
	}
}

// forkShMaps copies the parent's shared mappings into a fork child (which
// inherits the mappings) and reserves their pages on each backing, so a backing
// the parent later unmaps is not evicted while the child still maps it. The
// child's m.mu is not yet shared, so no lock is taken here. fs.shMu is taken per
// backing to make the reservation race-free against eviction.
func (c *memProc) forkShMaps(parent *memProc, fs *dfs) {
	c.fileMaps = slices.Clone(parent.fileMaps)
	for _, f := range c.fileMaps {
		f.h.add(int64((f.hi - f.lo) / pageSize))
	}
	if len(parent.shMaps) == 0 {
		return
	}
	c.shMaps = append([]shMap(nil), parent.shMaps...)
	fs.shMu.Lock()
	for i, s := range c.shMaps {
		s.sb.reserve(int64((s.hi - s.lo) / pageSize))
		if s.st != nil {
			c.shMaps[i].st = append([]uint8(nil), s.st...)
			s.holdWritable()
			s.sb.addUser(c)
		}
	}
	fs.shMu.Unlock()
}
