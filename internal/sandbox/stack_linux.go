package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
)

// The initial stack grows down on a fault as Linux grows a process's stack
// (expand_stack): the host maps it MAP_GROWSDOWN and grows it itself, within
// the stub process's RLIMIT_STACK, which follows the guest's, and never to
// within stack_guard_gap of an accessible mapping below. The record of the
// guest's mappings learns of a growth from the host (syncStack) when it
// matters: a call on memory between the stack's recorded bottom and the
// mapping below it, a lock of every mapping, a listing.

// hostStackLimit sets the stub process's RLIMIT_STACK soft limit to the
// guest's, cur, as far as the host's hard limit allows. A fork child's stub
// not yet checked in takes the guest's limit as it checks in (stackCheckIn).
func (g *dguest) hostStackLimit(cur uint64) {
	pid := int(g.mp.pid.Load())
	if pid == 0 {
		return
	}
	var r unix.Rlimit
	if unix.Prlimit(pid, unix.RLIMIT_STACK, nil, &r) != nil {
		return
	}
	r.Cur = min(cur, r.Max)
	unix.Prlimit(pid, unix.RLIMIT_STACK, &r, nil)
}

// setStackLimit is a setrlimit of RLIMIT_STACK on g's process.
func (g *dguest) setStackLimit(cur uint64) { g.hostStackLimit(cur) }

// stackCheckIn gives a fork child's stub, now known by pid, the guest's
// limit, which a prlimit may have changed while it was not.
func (g *dguest) stackCheckIn() {
	g.dfs.mu.Lock()
	cur := g.ps.rlim[rlimitStack].cur
	g.dfs.mu.Unlock()
	g.hostStackLimit(cur)
}

// stackFloor is the end of the guest's highest mapping below the stack: the
// stack may have grown down to it unseen. g.mp.mu held.
func (m *memProc) stackFloor() uint64 {
	r := m.vm.r
	i := sort.Search(len(r), func(i int) bool { return r[i].hi > m.stackLo })
	if i == 0 {
		return 0
	}
	return r[i-1].hi
}

// syncStackIn learns how far the stack has grown when [lo, hi) reaches
// below its recorded bottom, into the span it may have grown over. g.mp.mu
// held.
func (g *dguest) syncStackIn(lo, hi uint64) {
	m := g.mp
	if m.stackLo != 0 && lo < m.stackLo && hi > m.stackFloor() {
		g.syncStack()
	}
}

// syncStack takes the stack's bottom from the host's mapping of it and
// reports whether it moved. g.mp.mu held.
func (g *dguest) syncStack() bool {
	m := g.mp
	if m.stackLo == 0 {
		return false
	}
	lo, ok := hostVmaStart(int(m.pid.Load()), m.stackHi-1)
	if !ok || lo == m.stackLo {
		return false
	}
	g.stackGrew(lo)
	return true
}

// stackGrew records the stack as reaching down to lo, the part it grew
// over taking the flags of the stack's bottom. g.mp.mu held.
func (g *dguest) stackGrew(lo uint64) {
	m := g.mp
	if lo < m.stackLo {
		m.vmMu.Lock()
		nr := vmaRun{lo: lo, hi: m.stackLo, anon: true}
		if i := sort.Search(len(m.vm.r), func(i int) bool { return m.vm.r[i].hi > m.stackLo }); i < len(m.vm.r) && m.vm.r[i].lo <= m.stackLo {
			nr.fl = m.vm.r[i].fl
		}
		g.addMem(int64(m.vm.addAs(nr) + m.uncharged.sub(lo, m.stackLo)))
		m.noWrite.sub(lo, m.stackLo)
		m.vmMu.Unlock()
	}
	m.stackLo = lo
}

// hostVmaStart is where the host mapping of process pid that holds addr
// starts.
func hostVmaStart(pid int, addr uint64) (uint64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, false
	}
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		r, _, _ := bytes.Cut(line, []byte{' '})
		l, h, _ := bytes.Cut(r, []byte{'-'})
		lo, err1 := strconv.ParseUint(string(l), 16, 64)
		hi, err2 := strconv.ParseUint(string(h), 16, 64)
		if err1 == nil && err2 == nil && lo <= addr && addr < hi {
			return lo, true
		}
	}
	return 0, false
}
