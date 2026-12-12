//go:build darwin

package sandbox

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"github.com/go-webgpu/goffi/types"
	"github.com/samyfodil/laboon/stub/macos"
)

// The Rosetta host runs an arm64 guest that needsHvf without the hypervisor,
// wherever Rosetta is installed, which is faster per call than a VM exit. An arm64 Mach-O always has a 4 GiB __PAGEZERO, but
// an x86-64 one need not, and inside an x86-64 process running under Rosetta,
// arm64 code mapped with MAP_TRANSLATED_ALLOW_EXECUTE runs natively. So the
// stub is an x86-64 launcher (stub/macos/rlaunch.zig), patched as the x86-64
// stub is to leave the low 4 GiB to the guest, that maps the arm64 stub built
// for it (rosetta_root.zig, on rt.zig's libSystem) and executes ud2. The
// supervisor holds the task's EXC_BAD_INSTRUCTION port for that one
// exception: it moves the thread into arm64 state at the runtime's entry and
// takes Rosetta's own exception ports off the task, so that from then on a
// fault of the runtime or the guest is a signal the stub handles. The task's
// pages are 4 KiB, as Linux's, so AT_PAGESZ is 4096.
//
// What the launcher leaves for the supervisor, at a fixed address
// (stub/macos/rtabi.zig).
const (
	rosettaBox      = 0x6_f000_0000
	rosettaBoxMagic = 0x524f5345_54544121
)

// rosettaPresent reports whether Rosetta is installed, looked up once since
// it does not change while laboon runs. Only an arm64 supervisor can set an
// arm64 thread state on the launcher, so an x86-64 one never uses it.
var rosettaPresent = sync.OnceValue(func() bool {
	if runtime.GOARCH != "arm64" {
		return false
	}
	_, err := os.Stat("/Library/Apple/usr/libexec/oah/libRosettaRuntime")
	return err == nil
})

// hvfHook, when set, runs a guest that needsHvf in the hypervisor though
// Rosetta is present, so tests reach the fallback.
var hvfHook bool

// rosettaHost reports whether a guest that needsHvf runs in the Rosetta host
// rather than the hypervisor: wherever Rosetta is present.
func rosettaHost() bool {
	return !hvfHook && rosettaPresent()
}

// backend is the stub a guest program runs in.
type backend uint8

const (
	backendNative backend = iota
	backendHvf
	backendRosetta
)

// backendFor picks the stub for a program: the native one, unless it needsHvf,
// then the Rosetta host where Rosetta is present, else the hypervisor.
func backendFor(s *execSrc) backend {
	if !needsHvf(s) {
		return backendNative
	}
	if rosettaHost() {
		return backendRosetta
	}
	return backendHvf
}

// signedRosettaStub returns the launcher, patched like the x86-64 stub and
// ad-hoc signed.
func signedRosettaStub() (string, error) {
	b, err := patchStub(macstub.BinaryRosetta)
	if err != nil {
		return "", err
	}
	return signAdhoc(b, "rstub-", "")
}

const (
	excBadInstruction   = 2
	excMaskRosetta      = 0x7e // BAD_ACCESS, BAD_INSTRUCTION, ARITHMETIC, EMULATION, SOFTWARE, BREAKPOINT
	excMaskBadInsn      = 1 << excBadInstruction
	exceptionDefault    = 1
	machExceptionCodes  = 0x80000000
	armThreadState64    = 6
	armThreadState64Len = 68
	threadStateNone     = 5 // arm64
	sigSetmask          = 3
	rosettaStackTop     = rosettaBox + 0x4000 + 8<<20 - 64
)

var (
	rosettaOnce                                                  sync.Once
	rosettaErr                                                   error
	saExcPorts, thSetState, tkSetExcPorts, vmReadOver, mpDealloc *ffiCall
	pthSigmask                                                   *ffiCall
)

func initRosetta() error {
	rosettaOnce.Do(func() {
		if rosettaErr = initBroker(); rosettaErr != nil {
			return
		}
		if rosettaErr = initSpawn(); rosettaErr != nil {
			return
		}
		lib, err := ffiOpenLibSystem()
		if err != nil {
			rosettaErr = err
			return
		}
		for _, p := range []struct {
			c    **ffiCall
			name string
			args []*types.TypeDescriptor
		}{
			{&saExcPorts, "posix_spawnattr_setexceptionports_np", []*types.TypeDescriptor{ffiPtr, ffiU32, ffiU32, ffiS32, ffiS32}},
			{&thSetState, "thread_set_state", []*types.TypeDescriptor{ffiU32, ffiS32, ffiPtr, ffiU32}},
			{&tkSetExcPorts, "task_set_exception_ports", []*types.TypeDescriptor{ffiU32, ffiU32, ffiU32, ffiS32, ffiS32}},
			{&vmReadOver, "mach_vm_read_overwrite", []*types.TypeDescriptor{ffiU32, ffiU64, ffiU64, ffiPtr, ffiPtr}},
			{&mpDealloc, "mach_port_deallocate", []*types.TypeDescriptor{ffiU32, ffiU32}},
			{&pthSigmask, "pthread_sigmask", []*types.TypeDescriptor{ffiS32, ffiPtr, ffiPtr}},
		} {
			if *p.c, rosettaErr = ffiPrep(lib, p.name, ffiS32, p.args...); rosettaErr != nil {
				return
			}
		}
	})
	return rosettaErr
}

// rosettaThreadEndsHook, when set, has a Rosetta host stub's creation of a
// guest thread return only once that thread has ended.
var rosettaThreadEndsHook bool

// rosettaHandoffHook, when set, runs once a launcher's exception is taken,
// before it is answered.
var rosettaHandoffHook func()

// rosettaPort is the receive right the launcher's ud2 arrives on.
type rosettaPort struct {
	name uint32
	once sync.Once
}

func newRosettaPort() (*rosettaPort, error) {
	if err := initRosetta(); err != nil {
		return nil, err
	}
	var kr int32
	task, right, name := machTask, uint32(machPortRightReceive), uint32(0)
	namep := unsafe.Pointer(&name)
	mpAllocate.call(unsafe.Pointer(&kr), unsafe.Pointer(&task), unsafe.Pointer(&right), unsafe.Pointer(&namep))
	if kr != 0 {
		return nil, errors.New("rosetta: mach_port_allocate failed")
	}
	disp := uint32(machMsgTypeMakeSend)
	mpInsertRight.call(unsafe.Pointer(&kr), unsafe.Pointer(&task), unsafe.Pointer(&name), unsafe.Pointer(&name), unsafe.Pointer(&disp))
	if kr != 0 {
		return nil, errors.New("rosetta: mach_port_insert_right failed")
	}
	return &rosettaPort{name: name}, nil
}

// attach makes the port the spawned task's EXC_BAD_INSTRUCTION handler.
func (p *rosettaPort) attach(ap unsafe.Pointer) error {
	var rc int32
	mask, port := uint32(excMaskBadInsn), p.name
	codes := uint32(exceptionDefault | machExceptionCodes)
	behavior, flavor := int32(codes), int32(armThreadState64)
	saExcPorts.call(unsafe.Pointer(&rc), unsafe.Pointer(&ap), unsafe.Pointer(&mask), unsafe.Pointer(&port), unsafe.Pointer(&behavior), unsafe.Pointer(&flavor))
	if rc != 0 {
		return errors.New("rosetta: posix_spawnattr_setexceptionports_np failed")
	}
	return nil
}

// close destroys the port: a handoff still waiting on it (the launcher died
// before its ud2) returns.
func (p *rosettaPort) close() {
	p.once.Do(func() {
		var kr int32
		task, name, right, delta := machTask, p.name, uint32(machPortRightReceive), int32(-1)
		mpModRefs.call(unsafe.Pointer(&kr), unsafe.Pointer(&task), unsafe.Pointer(&name), unsafe.Pointer(&right), unsafe.Pointer(&delta))
	})
}

// handoff takes the launcher's ud2 and starts the runtime: the thread's arm64
// state becomes rt_entry(box) on the box's stack, and the task loses the
// exception ports Rosetta set, so the runtime's own signal handlers see its
// faults. It ends when the exception is served or the port is closed.
func (p *rosettaPort) handoff() {
	defer p.close()
	var m [128]uint32
	var kr int32
	mp := unsafe.Pointer(&m)
	opt, zero, rcv, port := int32(machRcvMsg), uint32(0), uint32(unsafe.Sizeof(m)), p.name
	mMsg.call(unsafe.Pointer(&kr), unsafe.Pointer(&mp), unsafe.Pointer(&opt), unsafe.Pointer(&zero), unsafe.Pointer(&rcv), unsafe.Pointer(&port), unsafe.Pointer(&zero), unsafe.Pointer(&zero))
	if kr != 0 {
		return
	}
	reply, id := m[2], int32(m[5])
	thread, task, exc := m[7], m[10], m[15]
	defer machDealloc(thread)
	defer machDealloc(task)
	ret := int32(5) // KERN_FAILURE: the thread dies of the exception
	if rosettaHandoffHook != nil {
		rosettaHandoffHook()
	}
	var box [6]uint64
	if exc == excBadInstruction && vmRead(task, rosettaBox, unsafe.Pointer(&box), uint64(unsafe.Sizeof(box))) && box[0] == rosettaBoxMagic {
		var st [armThreadState64Len / 2]uint64
		st[0] = rosettaBox
		if rosettaThreadEndsHook {
			st[1] = 1
		}
		st[31] = box[2]
		st[32] = box[1]
		if setArmState(thread, &st) {
			var rc int32
			mask, null := uint32(excMaskRosetta), uint32(0)
			behavior, none := int32(exceptionDefault), int32(threadStateNone)
			tkSetExcPorts.call(unsafe.Pointer(&rc), unsafe.Pointer(&task), unsafe.Pointer(&mask), unsafe.Pointer(&null), unsafe.Pointer(&behavior), unsafe.Pointer(&none))
			ret = 0
		}
	}
	var r [9]uint32
	r[0] = m[0] & 0x1f // the request's reply right, moved back
	r[1] = uint32(unsafe.Sizeof(r))
	r[2] = reply
	r[5] = uint32(id + 100)
	r[7] = 1 // NDR: little-endian integers
	r[8] = uint32(ret)
	rp := unsafe.Pointer(&r)
	opt, size := int32(machSendMsg), uint32(unsafe.Sizeof(r))
	mMsg.call(unsafe.Pointer(&kr), unsafe.Pointer(&rp), unsafe.Pointer(&opt), unsafe.Pointer(&size), unsafe.Pointer(&zero), unsafe.Pointer(&zero), unsafe.Pointer(&zero), unsafe.Pointer(&zero))
}

// setArmState sets thread's arm64 state. thread_set_state first waits for
// the thread to stop running, a wait that a signal to the calling thread
// aborts (KERN_ABORTED), and Go's threads take signals at any time
// (preemption, SIGCHLD): the call runs with this thread's signals blocked.
func setArmState(thread uint32, st *[armThreadState64Len / 2]uint64) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var rc, mrc int32
	how, all, old := int32(sigSetmask), ^uint32(0), uint32(0)
	allp, oldp, nilp := unsafe.Pointer(&all), unsafe.Pointer(&old), unsafe.Pointer(nil)
	pthSigmask.call(unsafe.Pointer(&mrc), unsafe.Pointer(&how), unsafe.Pointer(&allp), unsafe.Pointer(&oldp))
	flavor, cnt, stp := int32(armThreadState64), uint32(armThreadState64Len), unsafe.Pointer(st)
	thSetState.call(unsafe.Pointer(&rc), unsafe.Pointer(&thread), unsafe.Pointer(&flavor), unsafe.Pointer(&stp), unsafe.Pointer(&cnt))
	pthSigmask.call(unsafe.Pointer(&mrc), unsafe.Pointer(&how), unsafe.Pointer(&oldp), unsafe.Pointer(&nilp))
	return rc == 0
}

// vmRead reads n bytes at addr in task into dst. dst goes to the call as a
// pointer, never a number: a stack buffer whose address the call held as a
// number would be read into where the stack was before it moved.
func vmRead(task uint32, addr uint64, dst unsafe.Pointer, n uint64) bool {
	var kr int32
	var got uint64
	gotp := unsafe.Pointer(&got)
	vmReadOver.call(unsafe.Pointer(&kr), unsafe.Pointer(&task), unsafe.Pointer(&addr), unsafe.Pointer(&n), unsafe.Pointer(&dst), unsafe.Pointer(&gotp))
	return kr == 0 && got == n
}

func machDealloc(name uint32) {
	var kr int32
	task := machTask
	mpDealloc.call(unsafe.Pointer(&kr), unsafe.Pointer(&task), unsafe.Pointer(&name))
}
