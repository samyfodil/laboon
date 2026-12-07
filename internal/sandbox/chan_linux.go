package sandbox

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The shared layer's channel and guest-memory hooks on Linux. The handshake
// itself (a shared futex on page.state) is chan.go's; guest memory is the
// stub process's own, read and written with process_vm_readv/writev.

// hostChan is the channel as the shared code holds it.
type hostChan = channel

// execPinsSlots: an exec holds its retired threads' slots while it awaits
// their stub threads (takeOverGroup), which share its address space.
const execPinsSlots = true

// wake unblocks the supervisor's own wait on this slot.
func (c *channel) wake() {
	unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&c.page.state)), futexWake, 1, 0, 0, 0)
}

// The slot's scratch space for the stub's replies, past the stub's own
// thread state.
const lxScratchOff = stubRecOff + stubLocalLen

func (g *dguest) scratch() []byte {
	o := g.slot*slotSize + lxScratchOff
	return g.mem[o : (g.slot+1)*slotSize]
}

// scratchAddr is where the stub sees scratch().
func (g *dguest) scratchAddr() uint64 { return slotsAddr + uint64(g.slot*slotSize+lxScratchOff) }

// strPage bounds each read of a guest C string: a peek past it could reach
// an unmapped page and fail where the string itself is readable.
const strPage = 4096

func (g *dguest) readMem(addr uint64, n int) ([]byte, error) {
	b := make([]byte, n)
	return b, g.getBuf(addr, b)
}

// writeMem copies data into guest memory. A copy that stops at a lazy
// mapping's page not yet read (pager_linux.go) has the page filled and is
// made again: a copy has no side effect to repeat.
func (g *dguest) writeMem(addr uint64, data []byte) error {
	err := g.mp.write(addr, data)
	if err != nil {
		defer g.unpinFrom(len(g.pins))
		if g.pageIn(addr, addr+uint64(len(data)), true) {
			err = g.mp.write(addr, data)
		}
	}
	return err
}

// writeMemCross is writeMem into another process's memory.
func (g *dguest) writeMemCross(addr uint64, data []byte) error { return g.writeMem(addr, data) }

// ioBuf returns a buffer for up to n bytes on their way to or from guest
// memory: the slot's window, which only this thread uses.
func (g *dguest) ioBuf(n int) []byte {
	g.flushOuts() // the window may hold results not yet copied out
	return g.window()[:min(n, winSize)]
}

func (g *dguest) putBuf(addr uint64, b []byte) error { return g.writeMem(addr, b) }

func (g *dguest) getBuf(addr uint64, b []byte) error {
	err := g.mp.read(addr, b)
	if err != nil {
		defer g.unpinFrom(len(g.pins))
		if g.pageIn(addr, addr+uint64(len(b)), false) {
			err = g.mp.read(addr, b)
		}
	}
	return err
}

// ended reports the channel ended (end): a thread retired by an exec, or of
// pid 1, whose channel has no stop of its own, gives up its waits on it.
func (c *channel) ended() bool { return atomic.LoadUint32(&c.page.state) == stDead }
