//go:build darwin || linux

package sandbox

import (
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// eventfd is a guest eventfd: the 64-bit counter, readable while non-zero
// and writable while below its maximum (evOps).
type eventfd struct {
	pollNote
	mu   sync.Mutex
	cond *sync.Cond
	n    uint64
	sem  bool
	id   int64
}

const eventfdMax = ^uint64(0) - 1

// setCount sets the counter and wakes its blocked readers and writers and its
// pollers, as every eventfd read (key POLLOUT) and write (POLLIN) does on
// Linux. Called with mu held.
func (ev *eventfd) setCount(n uint64) {
	key := uint16(lxPollIn)
	if n < ev.n {
		key = lxPollOut
	}
	ev.n = n
	ev.cond.Broadcast()
	ev.touchKey(key)
}

func (g *dguest) eventfd2(initval uint64, flags int64) int64 {
	// Reject unknown flags, as the kernel does: Chromium's Linux Mojo channel
	// probes this (eventfd2 with all bits set, expecting EINVAL) to gate its
	// shared-memory fast path, and a permissive answer fails its CHECK.
	if flags&^(lxEfdSemaphore|lxONonblock|lxOCloexec) != 0 {
		return sErr(lxEINVAL)
	}
	ev := &eventfd{pollNote: g.pollNote(), n: initval, sem: flags&lxEfdSemaphore != 0, id: eventfdIDs.Add(1) - 1}
	ev.cond = sync.NewCond(&ev.mu)
	d := &dfile{gp: "anon_inode:[eventfd]", stub: -1, ev: ev}
	d.nonblock.Store(flags&lxONonblock != 0)
	fd := g.ft.add(d, 0)
	if flags&lxOCloexec != 0 {
		g.ft.setCloexec(fd, true)
	}
	return int64(fd)
}

func (g *dguest) eventfdRead(d *dfile, vec [][2]uint64) int64 {
	if iovTotal(vec) < 8 {
		return sErr(lxEINVAL)
	}
	ev := d.ev
	ev.mu.Lock()
	for ev.n == 0 {
		if d.nonblock.Load() {
			ev.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		if !g.condWaitIntr(ev.cond) {
			ev.mu.Unlock()
			return restartSys
		}
	}
	v := ev.n
	if ev.sem {
		v = 1
	}
	ev.setCount(ev.n - v)
	ev.mu.Unlock()
	var b [8]byte
	put64(b[:], v)
	if e := g.scatter(vec, 0, b[:]); e != 0 {
		return sErr(e)
	}
	return 8
}

func (g *dguest) eventfdWrite(d *dfile, vec [][2]uint64) int64 {
	if iovTotal(vec) < 8 {
		return sErr(lxEINVAL)
	}
	b, e := g.gather(vec, 0, 8)
	if e != 0 {
		return sErr(e)
	}
	v := le64(b)
	if v == ^uint64(0) {
		return sErr(lxEINVAL)
	}
	ev := d.ev
	ev.mu.Lock()
	// The counter holds at most 2^64-2: a write that would pass it blocks
	// until a read makes room.
	for ev.n > eventfdMax-v {
		if d.nonblock.Load() {
			ev.mu.Unlock()
			return sErr(lxEAGAIN)
		}
		if !g.condWaitIntr(ev.cond) {
			ev.mu.Unlock()
			return restartSys
		}
	}
	ev.setCount(ev.n + v)
	ev.mu.Unlock()
	return 8
}

// evOps is an eventfd.
type evOps struct{ anonOps }

func (evOps) read(g *dguest, d *dfile, v [][2]uint64, _ int64) int64 { return g.eventfdRead(d, v) }
func (evOps) write(g *dguest, d *dfile, v [][2]uint64) int64 {
	return eachVec(v, func(b [][2]uint64) int64 { return g.eventfdWrite(d, b) })
}

func (evOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	ev := d.ev
	ev.mu.Lock()
	defer ev.mu.Unlock()
	queue(&ev.wq, w)
	var m uint16
	if ev.n > 0 {
		m |= lxPollIn
	}
	if ev.n < eventfdMax {
		m |= lxPollOut
	}
	return m, pollQueue
}

// anonFile is the host file of an anonymous-inode description: none.
func anonFile(string) (*os.File, lxErrno) { return nil, 0 }

func fillPipe(f *os.File) {
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 4096)
	rc.Write(func(fd uintptr) bool {
		for {
			if n, err := unix.Write(int(fd), buf); n <= 0 || err != nil {
				return true
			}
		}
	})
}

func drainPipe(f *os.File) {
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 4096)
	rc.Read(func(fd uintptr) bool {
		for {
			if n, err := unix.Read(int(fd), buf); n <= 0 || err != nil {
				return true
			}
		}
	})
}

func (evOps) fdinfo(_ *dguest, d *dfile) string {
	ev := d.ev
	ev.mu.Lock()
	defer ev.mu.Unlock()
	return eventfdInfo(ev.n, ev.id, ev.sem)
}
