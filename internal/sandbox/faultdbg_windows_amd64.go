//go:build windows && amd64

package sandbox

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The supervisor is the Windows debugger of every x86-64 stub, from before its
// guest runs, and uses that only to move a guest thread's fault off the guest
// stack. Windows offers a first-chance exception to the debugger before it
// writes anything to the user stack; without one it writes the exception frame
// just below the faulting rsp, over the red zone x86-64 Linux code keeps live
// values in. The stub takes faults on purpose (lazy file views, JIT W^X flips,
// syscall sites left as traps, %fs accesses), so each would corrupt it.
//
// On a guest thread's fault the loop points the thread at the stub's
// lc_fault_entry on its stub stack, changing only rip, rsp and rflags, and
// leaves those and the exception record in the thread's signal record
// (dbgHandoffOff). The stub handles the fault there as its vectored handler
// would and resumes the guest itself (stub/windows/x86_64.zig). Any other
// exception goes on to the vectored handler as before.
//
// The debug API is thread-affine: the thread that connected waits for and
// continues every event, so one loop on a locked OS thread serves every stub.
// A debuggee is frozen while one of its events is pending, so every event is
// answered at once. A fork child, cloned by its stub, inherits the debugger.

var (
	procDbgUiConnectToDbg         = modNtdll.NewProc("DbgUiConnectToDbg")
	procDbgUiGetThreadDebugObject = modNtdll.NewProc("DbgUiGetThreadDebugObject")
	procNtDebugActiveProcess      = modNtdll.NewProc("NtDebugActiveProcess")
	procWaitForDebugEventEx       = modKernel32.NewProc("WaitForDebugEventEx")
	procContinueDebugEvent        = modKernel32.NewProc("ContinueDebugEvent")
	procDebugSetProcessKillOnExit = modKernel32.NewProc("DebugSetProcessKillOnExit")
)

const (
	dbgException     = 1
	dbgCreateThread  = 2
	dbgCreateProcess = 3
	dbgExitThread    = 4
	dbgExitProcess   = 5
	dbgLoadDll       = 6

	dbgContinue      = 0x00010002
	dbgNotHandled    = 0x80010001
	contextControl   = 0x100001
	eflagsTF         = 0x100
	statusPortSet    = 0xC0000048
	statusBadHandle  = 0xC0000008
	statusNoClose    = 0xC0000235
	statusBreakpoint = 0x80000003

	// dbgHandoffOff is where in a thread's signal record the loop leaves a
	// fault it moved (stub/windows/sig.zig handoffPtr): rip, rsp, rflags, a
	// pad word, then the 152-byte EXCEPTION_RECORD.
	dbgHandoffOff = 0xc00
	// tebStubStack is the TEB slot holding the thread's stub stack top
	// (SLOT_STK), followed by its channel slot (SLOT_CHAN).
	tebStubStack = 0x1660
	// stubStackSpan bounds how far below its top a stub stack is used: a
	// fault with rsp there is the stub's, never moved.
	stubStackSpan = 1 << 20
)

// debugEvent is DEBUG_EVENT (minwinbase.h) on x86-64: the union is at 16.
type debugEvent struct {
	code, pid, tid, _ uint32
	u                 [160]byte
}

func (e *debugEvent) word(off int) uint64 {
	return *(*uint64)(unsafe.Pointer(&e.u[off]))
}

// dbgStub is what the loop needs of a registered stub: its signal entry
// points and channel base (st), and its run's signal area.
type dbgStub struct {
	st   *winStub
	area []byte
}

var faultDbg struct {
	once  sync.Once
	obj   windows.Handle
	err   error
	mu    sync.Mutex
	stubs map[uint32]*dbgStub // OS pid
}

// faultDebug makes the supervisor proc's debugger, before its guest runs: a
// stub that has reported ready and waits for its start, or a fork child
// waiting for its check-in (which has the debugger already, from its parent).
func faultDebug(proc windows.Handle, st *winStub, sr *sigRun) error {
	d := &faultDbg
	d.once.Do(startFaultDbg)
	if d.err != nil {
		return d.err
	}
	pid, err := windows.GetProcessId(proc)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.stubs[pid] = &dbgStub{st: st, area: sr.area}
	d.mu.Unlock()
	if r, _, _ := procNtDebugActiveProcess.Call(uintptr(proc), uintptr(d.obj)); r != 0 && uint32(r) != statusPortSet {
		d.mu.Lock()
		delete(d.stubs, pid)
		d.mu.Unlock()
		return fmt.Errorf("debug stub: NTSTATUS %#x", uint32(r))
	}
	return nil
}

func startFaultDbg() {
	d := &faultDbg
	d.stubs = map[uint32]*dbgStub{}
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		if r, _, _ := procDbgUiConnectToDbg.Call(); r != 0 {
			d.err = fmt.Errorf("debugger: NTSTATUS %#x", uint32(r))
			close(ready)
			return
		}
		h, _, _ := procDbgUiGetThreadDebugObject.Call()
		d.obj = windows.Handle(h)
		procDebugSetProcessKillOnExit.Call(1)
		close(ready)
		newDbgLoop().run()
	}()
	<-ready
}

type dbgThread struct {
	h   windows.Handle
	teb uint64
}

type dbgProc struct {
	h       windows.Handle
	lo, hi  uint64 // the stub's image
	threads map[uint32]dbgThread
}

type dbgLoop struct {
	procs      map[uint32]*dbgProc
	ntLo, ntHi uint64
	ctx        *winContext
}

func newDbgLoop() *dbgLoop {
	l := &dbgLoop{procs: map[uint32]*dbgProc{}}
	buf := make([]byte, unsafe.Sizeof(winContext{})+16)
	l.ctx = (*winContext)(unsafe.Pointer((uintptr(unsafe.Pointer(&buf[0])) + 15) &^ 15))
	l.ntLo, l.ntHi = ntdllImage()
	return l
}

func (l *dbgLoop) run() {
	var ev debugEvent
	for {
		if r, _, _ := procWaitForDebugEventEx.Call(uintptr(unsafe.Pointer(&ev)), uintptr(windows.INFINITE)); r == 0 {
			continue
		}
		status := uint32(dbgContinue)
		switch ev.code {
		case dbgCreateProcess:
			if f := windows.Handle(ev.word(0)); f != 0 {
				windows.CloseHandle(f)
			}
			p := &dbgProc{h: windows.Handle(ev.word(8)), threads: map[uint32]dbgThread{}}
			p.lo = ev.word(24)
			p.hi = p.lo + imageSize(p.h, p.lo)
			p.threads[ev.tid] = dbgThread{h: windows.Handle(ev.word(16)), teb: ev.word(40)}
			l.procs[ev.pid] = p
		case dbgCreateThread:
			if p := l.procs[ev.pid]; p != nil {
				p.threads[ev.tid] = dbgThread{h: windows.Handle(ev.word(0)), teb: ev.word(8)}
			}
		case dbgExitThread:
			if p := l.procs[ev.pid]; p != nil {
				delete(p.threads, ev.tid)
			}
		case dbgExitProcess:
			delete(l.procs, ev.pid)
			faultDbg.mu.Lock()
			delete(faultDbg.stubs, ev.pid)
			faultDbg.mu.Unlock()
		case dbgLoadDll:
			if f := windows.Handle(ev.word(0)); f != 0 {
				windows.CloseHandle(f)
			}
		case dbgException:
			status = l.exception(&ev)
		}
		procContinueDebugEvent.Call(uintptr(ev.pid), uintptr(ev.tid), uintptr(status))
	}
}

// imageSize reads SizeOfImage from the PE headers of the image at base in
// process h.
func imageSize(h windows.Handle, base uint64) uint64 {
	var lfanew, size uint32
	if windows.ReadProcessMemory(h, uintptr(base+0x3c), (*byte)(unsafe.Pointer(&lfanew)), 4, nil) != nil {
		return 0
	}
	if windows.ReadProcessMemory(h, uintptr(base+uint64(lfanew)+0x50), (*byte)(unsafe.Pointer(&size)), 4, nil) != nil {
		return 0
	}
	return uint64(size)
}

// exception answers a first-chance exception: one a guest thread took in guest
// code moves to the stub stack (DBG_CONTINUE); any other goes on to the
// stub's vectored handler, as with no debugger.
func (l *dbgLoop) exception(ev *debugEvent) uint32 {
	code := uint32(ev.word(0))
	if *(*uint32)(unsafe.Pointer(&ev.u[152])) == 0 { // dwFirstChance
		return dbgNotHandled
	}
	// Only with a debugger does closing a bad handle raise: carry on as
	// without one.
	if code == statusBadHandle || code == statusNoClose {
		return dbgContinue
	}
	p := l.procs[ev.pid]
	if p == nil {
		return dbgNotHandled
	}
	t, ok := p.threads[ev.tid]
	if !ok {
		return dbgNotHandled
	}
	if l.hostCode(p, ev.word(16)) {
		// ntdll breaks into its debugger once in a process created under one
		// (a fork child): carry on past it.
		if code == statusBreakpoint && ev.word(16) >= l.ntLo && ev.word(16) < l.ntHi {
			return dbgContinue
		}
		return dbgNotHandled
	}
	faultDbg.mu.Lock()
	ds := faultDbg.stubs[ev.pid]
	faultDbg.mu.Unlock()
	if ds == nil || ds.st.fault == 0 {
		return dbgNotHandled
	}
	var tls [2]uint64
	if windows.ReadProcessMemory(p.h, uintptr(t.teb+tebStubStack), (*byte)(unsafe.Pointer(&tls[0])), 16, nil) != nil {
		return dbgNotHandled
	}
	top, slotAt := tls[0], tls[1]
	if top == 0 || slotAt < ds.st.chanBase || (slotAt-ds.st.chanBase)/slotSize >= maxSlots {
		return dbgNotHandled
	}
	o := tOff(int((slotAt - ds.st.chanBase) / slotSize))
	if atomic.LoadUint32((*uint32)(unsafe.Pointer(&ds.area[o+stBusy]))) != 0 ||
		atomic.LoadUint32((*uint32)(unsafe.Pointer(&ds.area[o+stInHandler]))) != 0 {
		return dbgNotHandled
	}
	// A signal's context steal (wakeThread) must not interleave with this.
	ds.st.ctxMu.Lock()
	defer ds.st.ctxMu.Unlock()
	c := l.ctx
	c.ContextFlags = contextControl
	if r, _, _ := procGetThreadContext.Call(uintptr(t.h), uintptr(unsafe.Pointer(c))); r == 0 {
		return dbgNotHandled
	}
	if l.hostCode(p, c.Rip) || (c.Rsp <= top && top-c.Rsp < stubStackSpan) {
		return dbgNotHandled
	}
	// The vectored handler sees a breakpoint's rip at the int3, as the
	// exception address is; the thread's own rip is past it.
	rip := c.Rip
	if code == statusBreakpoint {
		rip--
	}
	h := ds.area[o+dbgHandoffOff:]
	*(*uint64)(unsafe.Pointer(&h[0])) = rip
	*(*uint64)(unsafe.Pointer(&h[8])) = c.Rsp
	*(*uint64)(unsafe.Pointer(&h[16])) = uint64(c.EFlags)
	copy(h[32:32+152], ev.u[:152])
	c.Rip = uint64(ds.st.fault)
	c.Rsp = top
	c.EFlags &^= eflagsTF
	if r, _, _ := procSetThreadContext.Call(uintptr(t.h), uintptr(unsafe.Pointer(c))); r == 0 {
		return dbgNotHandled
	}
	return dbgContinue
}

// hostCode reports whether pc is the stub's own code or ntdll's, where a
// fault is the stub's and its vectored handler takes it in place.
func (l *dbgLoop) hostCode(p *dbgProc, pc uint64) bool {
	return (pc >= p.lo && pc < p.hi) || (pc >= l.ntLo && pc < l.ntHi)
}
