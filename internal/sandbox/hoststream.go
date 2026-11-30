//go:build darwin || linux || windows

package sandbox

import "github.com/samyfodil/laboon/core"

// hostStreamOps is a host stream the guest was handed from outside its
// filesystem: the run's stdio pipe or the caller's own stdio stream, or a
// pipe or device received over a host socket. Its bytes, readiness and
// identity are the host descriptor's (d.f), which only this implementation
// touches; a run's stdio reads also ask the stdin feed (stdioRead).
type hostStreamOps struct{ streamOps }

func (hostStreamOps) read(g *dguest, d *dfile, v [][2]uint64, ask int64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	if d.stub < 0 {
		return g.readHost(d, v, min(iovTotal(v), ioChunk))
	}
	var total int64
	for _, x := range v {
		if x[1] == 0 {
			continue
		}
		if d.feed != nil && total > 0 && d.feed.held() == 0 {
			break // the rest would wait for input the guest has not asked for
		}
		n := min(int64(x[1]), ioChunk)
		r := g.stdioRead(d, x[0], n, min(max(ask-total, n), ioChunk))
		if r < 0 {
			if total > 0 {
				return total
			}
			return r
		}
		total += r
		if r < int64(x[1]) {
			break
		}
	}
	return total
}

func (hostStreamOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	if badLen(v) {
		return sErr(lxEINVAL)
	}
	return g.writeHost(d, v, int64(iovTotal(v)))
}

func (hostStreamOps) release(d *dfile) { d.releaseAll() }

// specialOps is a special file of the guest's filesystem served by a host
// descriptor of its own: a device node of a backend opened in place, or a
// device the run was given. Its bytes are the descriptor's, its identity and
// attributes its node's (d.sn) and handle's (d.hf).
type specialOps struct{ hostStreamOps }

func (specialOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) { return g.specialStat(d) }

func (specialOps) setattr(g *dguest, d *dfile, u core.AttrUpdate) lxErrno {
	return g.handleSetAttr(d, u)
}

func (specialOps) fallocate(*dguest, *dfile, int64, int64, int64) int64 { return sErr(lxENODEV) }

// specialStat is fstat of a special through its vfs handle, else its node,
// never the raw descriptor; its identity is the node's (the overlay's, kept
// across copy-up).
func (g *dguest) specialStat(d *dfile) (lxStat, lxErrno) {
	var a core.Attr
	var id core.NodeID
	if h := d.metaFile(); h != nil {
		info, err := h.Stat()
		if err != nil {
			return lxStat{}, osErrno(err)
		}
		a, id = info.Attr(), info.ID()
	} else {
		var err error
		if a, err = d.sn.Stat(); err != nil {
			return lxStat{}, osErrno(err)
		}
	}
	if d.sn != nil {
		id = d.sn.ID()
	}
	st := nodeStat(a, id)
	if p := d.perm().Load(); p&permSet != 0 {
		st.mode = st.mode&^0o7777 | p&0o7777
	}
	return st, 0
}
