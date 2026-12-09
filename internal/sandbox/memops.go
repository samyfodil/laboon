//go:build darwin || linux || windows

package sandbox

import "github.com/samyfodil/laboon/core"

// memOps is an open synthetic /proc, /sys or cgroup file (d.mem): Linux's
// seq_file and simple_attr files, whose bytes are generated on demand from
// the node, and /proc/<pid>/mem, which reads and writes the process's memory.
type memOps struct {
	fsXattrs
	noMap
}

func (memOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 {
	m := d.mem
	if !m.rd {
		return sErr(lxEBADF)
	}
	if badLen(v) || m.nsHandle() {
		return sErr(lxEINVAL)
	}
	m.mu.Lock()
	if m.memory != nil {
		defer m.mu.Unlock()
		return eachVec(v, func(x [][2]uint64) int64 {
			r := g.procMemIO(m, x[0][0], int64(x[0][1]), m.pos, false)
			if r > 0 {
				m.pos += r
			}
			return r
		})
	}
	b := m.readAt(g, int64(iovTotal(v)), m.pos)
	m.pos += int64(len(b))
	m.mu.Unlock()
	if g.scatter(v, 0, b) != 0 {
		return sErr(lxEFAULT)
	}
	return int64(len(b))
}

func (memOps) pread(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	m := d.mem
	if !m.rd {
		return sErr(lxEBADF)
	}
	if badLen(v) || off < 0 || m.nsHandle() {
		return sErr(lxEINVAL)
	}
	if m.memory != nil {
		var done int64
		return eachVec(v, func(x [][2]uint64) int64 {
			r := g.procMemIO(m, x[0][0], int64(x[0][1]), off+done, false)
			if r > 0 {
				done += r
			}
			return r
		})
	}
	m.mu.Lock()
	b := m.readAt(g, int64(iovTotal(v)), off)
	m.mu.Unlock()
	if g.scatter(v, 0, b) != 0 {
		return sErr(lxEFAULT)
	}
	return int64(len(b))
}

func (memOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	m := d.mem
	if !m.wr {
		return sErr(lxEBADF)
	}
	if m.memory != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		return eachVec(v, func(x [][2]uint64) int64 {
			r := g.procMemIO(m, x[0][0], int64(x[0][1]), m.pos, true)
			if r > 0 {
				m.pos += r
			}
			return r
		})
	}
	return eachVec(v, func(x [][2]uint64) int64 { return g.memPut(m, x[0][0], int64(x[0][1])) })
}

// pwrite of a tunable stores the value as write does: Linux's tunables
// (sysctls, oom_score_adj) parse the buffer whatever the offset. A read-only
// file is a seq_file, which seq_open makes not pwritable (ESPIPE).
func (memOps) pwrite(g *dguest, d *dfile, v [][2]uint64, off int64) int64 {
	m := d.mem
	if m.memory == nil && !m.n.write {
		return sErr(lxESPIPE)
	}
	if !m.wr {
		return sErr(lxEBADF)
	}
	if badLen(v) || off < 0 {
		return sErr(lxEINVAL)
	}
	if m.memory != nil {
		var done int64
		return eachVec(v, func(x [][2]uint64) int64 {
			r := g.procMemIO(m, x[0][0], int64(x[0][1]), off+done, true)
			if r > 0 {
				done += r
			}
			return r
		})
	}
	return eachVec(v, func(x [][2]uint64) int64 { return g.memPut(m, x[0][0], int64(x[0][1])) })
}

// memPut hands a write's bytes to a writable synthetic file's node, which
// takes the value or drops it.
func (g *dguest) memPut(m *memFile, addr uint64, n int64) int64 {
	if n < 0 {
		return sErr(lxEINVAL)
	}
	if m.n.put != nil {
		b, err := g.readMem(addr, int(min(n, 4096)))
		if err != nil {
			return sErr(lxEFAULT)
		}
		if e := m.n.put(g, &m.by, b); e != 0 {
			return sErr(e)
		}
	}
	return n
}

// seek moves the offset; a synthetic seq_file has no SEEK_END.
func (memOps) seek(g *dguest, d *dfile, off, whence int64) int64 {
	m := d.mem
	m.mu.Lock()
	defer m.mu.Unlock()
	var base int64
	switch whence {
	case 0:
	case 1:
		base = m.pos
	default:
		return sErr(lxEINVAL)
	}
	if base+off < 0 {
		return sErr(lxEINVAL)
	}
	m.pos = base + off
	return m.pos
}

func (memOps) getdents(*dguest, *dfile, uint64, int64) int64 { return sErr(lxENOTDIR) }

// ioctl answers FIONREAD as for any regular file, i_size (0 for procfs) less
// the offset; the files have no ioctls of their own.
func (memOps) ioctl(g *dguest, d *dfile, req, arg uint64) int64 {
	if req != lxFIONREAD {
		return sErr(lxENOTTY)
	}
	d.mem.mu.Lock()
	pos := d.mem.pos
	d.mem.mu.Unlock()
	var b [4]byte
	put32(b[:], uint32(int32(-pos)))
	return g.putMem(arg, b[:])
}

func (memOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) {
	return pollDefaultMask, pollFixed
}

func (memOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	if n := d.spec.Node; n != nil && d.isNsFile() {
		if ol, ok := n.(core.ObjectLinker); ok {
			n = ol.LinkedObject()
		}
		a, err := n.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		return nodeStat(a, n.ID()), 0
	}
	st := g.linuxStat(pfi{name: d.mem.name, n: d.mem.n, id: d.mem.id})
	if d.spec.Node != nil {
		if a, err := d.spec.Node.Stat(); err == nil && a.Blksize > 0 {
			st.blksize = uint32(a.Blksize)
		}
	}
	return st, 0
}

// setattr refuses a mode change and takes the rest unkept, as proc_setattr.
func (memOps) setattr(_ *dguest, _ *dfile, u core.AttrUpdate) lxErrno {
	if u.Mode != nil {
		return lxEPERM
	}
	return 0
}

func (memOps) statfs(g *dguest, d *dfile) (core.StatFS, error) { return g.statfsPath(d.name()) }

// truncate of a file opened for writing succeeds and changes nothing, as
// proc_setattr takes ATTR_SIZE without a size of its own.
func (memOps) truncate(*dguest, *dfile, int64) int64 { return 0 }

func (memOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxEOPNOTSUPP) }
func (memOps) fsync(*dguest, *dfile, bool) int64                    { return sErr(lxEINVAL) }
func (memOps) setFlags(*dguest, *dfile, int64)                      {}
func (memOps) release(d *dfile)                                     { d.releaseAll() }

func (memOps) reopen(_ *dguest, d *dfile, _ int64) (*dfile, lxErrno) { return d, 0 }
