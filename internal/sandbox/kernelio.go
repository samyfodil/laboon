//go:build darwin || linux || windows

package sandbox

// kernelIO is a kind's data plane for the copies the supervisor makes itself
// (sendfile, splice, copy_file_range), Linux's kernel_read and kernel_write
// through the file's read_iter and write_iter; a kind without one has none
// (EINVAL). off >= 0 reads or writes there (ESPIPE for a stream), off < 0 at
// the description's offset, moving it; nonblock adds O_NONBLOCK for the call.
// End of file is a short count with no error.
type kernelIO interface {
	kread(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error)
	kwrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error)
}

func (d *dfile) kio() kernelIO {
	k, _ := d.ops.(kernelIO)
	return k
}

// hasData reports whether d has a data plane the supervisor's copies can use.
func (d *dfile) hasData() bool { return d.kio() != nil }

// positional reports whether d's bytes can be read at any offset, as a
// sendfile source's must.
func (d *dfile) positional() bool {
	switch d.ops.(type) {
	case regOps, devOps:
		return true
	}
	return d.isRegular()
}

func (g *dguest) kread(d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	k := d.kio()
	if k == nil {
		return 0, lxErr(lxEINVAL)
	}
	return k.kread(g, d, b, off, nonblock)
}

func (g *dguest) kwrite(d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	k := d.kio()
	if k == nil {
		return 0, lxErr(lxEINVAL)
	}
	if len(b) > 0 {
		g.killPriv(d)
	}
	return k.kwrite(g, d, b, off, nonblock)
}

func (regOps) kread(_ *dguest, d *dfile, b []byte, off int64, _ bool) (int, error) {
	if off >= 0 {
		return d.vfReadAt(b, off)
	}
	return d.vfRead(b)
}

// kwrite of an O_APPEND description appends wherever off is, as Linux's
// pwrite does.
func (regOps) kwrite(_ *dguest, d *dfile, b []byte, off int64, _ bool) (int, error) {
	if off < 0 || d.fx.oflags&lxOAppend != 0 {
		return d.vfWrite(b)
	}
	return d.vfWriteAt(b, off)
}

// kread of a pipe end is its supervisor pipe's, or its host pipe's.
func (pipeOps) kread(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	if d.pipe != nil && d.pipe.io != nil {
		return d.pipe.io.read(g, d, b, nonblock || d.nonblock.Load(), false)
	}
	return hostKRead(g, d, b, -1, nonblock)
}

func (pipeOps) kwrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	if off >= 0 {
		return 0, lxErr(lxESPIPE)
	}
	if d.pipe != nil && d.pipe.io != nil {
		return d.pipe.io.write(g, d, b, nonblock || d.nonblock.Load())
	}
	return hostKWrite(g, d, b, -1, nonblock)
}

// kread of a host stream: SPLICE_F_NONBLOCK (nonblock) is a pipe's alone.
func (hostStreamOps) kread(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	return hostKRead(g, d, b, off, nonblock && d.isPipe())
}

func (hostStreamOps) kwrite(g *dguest, d *dfile, b []byte, off int64, nonblock bool) (int, error) {
	return hostKWrite(g, d, b, off, nonblock)
}

// teeIO is a pipe kind's part in tee(2): up to n of the bytes in holds,
// duplicated into out without consuming them. It never waits (EAGAIN while in
// is empty with a writer or out has no room); 0 is in's end of file.
type teeIO interface {
	ktee(g *dguest, in, out *dfile, n int) (int, lxErrno)
}

// pipePeek is a supervisor pipe's head: the bytes it holds, copied without
// taking them, never waiting (EAGAIN); 0 is end of file.
type pipePeek interface {
	peek(b []byte) (int, lxErrno)
}

// pipeSplice is a pipe kind's part in splice: head copies up to len(b) of the
// bytes the pipe behind d holds without taking them (EAGAIN while it is empty
// with a writer, 0 at its end of file), and room is how many bytes it takes
// now. ok is false for a pipe that offers neither.
type pipeSplice interface {
	head(d *dfile, b []byte) (n int, e lxErrno, ok bool)
	room(d *dfile) (n int, ok bool)
}

// pipeFree is a supervisor pipe's free space.
type pipeFree interface{ room() int }

func (pipeOps) head(d *dfile, b []byte) (int, lxErrno, bool) {
	if d.pipe == nil || d.pipe.io == nil {
		return hostPipeHead(d, b)
	}
	pk, ok := d.pipe.io.(pipePeek)
	if !ok {
		return 0, 0, false
	}
	n, e := pk.peek(b)
	return n, e, true
}

func (pipeOps) room(d *dfile) (int, bool) {
	if d.pipe == nil || d.pipe.io == nil {
		return hostPipeRoom(d)
	}
	r, ok := d.pipe.io.(pipeFree)
	if !ok {
		return 0, false
	}
	return r.room(), true
}

func (hostStreamOps) head(d *dfile, b []byte) (int, lxErrno, bool) { return hostPipeHead(d, b) }

func (hostStreamOps) room(d *dfile) (int, bool) { return hostPipeRoom(d) }

// ktee of a supervisor pipe peeks it and writes what it saw into out; of a
// host pipe, it is the host's own tee.
func (pipeOps) ktee(g *dguest, in, out *dfile, n int) (int, lxErrno) {
	var pk pipePeek
	if in.pipe != nil {
		pk, _ = in.pipe.io.(pipePeek)
	}
	if pk == nil {
		return hostTee(in, out, n)
	}
	buf := make([]byte, min(n, ioChunk))
	r, e := pk.peek(buf)
	if e != 0 {
		return 0, e
	}
	if r == 0 {
		switch m, _ := out.ops.poll(g, out, nil); {
		case m&lxPollErr != 0:
			return 0, lxEPIPE
		case m&lxPollOut == 0:
			return 0, lxEAGAIN
		}
		return 0, 0
	}
	w, err := g.kwrite(out, buf[:r], -1, true)
	if err != nil {
		return 0, ioErrno(err)
	}
	return w, 0
}

func (hostStreamOps) ktee(_ *dguest, in, out *dfile, n int) (int, lxErrno) {
	return hostTee(in, out, n)
}
