package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The Rosetta host (Config.RosettaHost) exists only for an arm64 supervisor on
// macOS, which is why these tests build for darwin/arm64 alone. Elsewhere the
// option does nothing and the non-PIE tests cover the hypervisor.

// TestRosettaHostHello runs a static non-PIE program linked at 0x400000 in
// the Rosetta host: stdio, the break, mmap and exit_group.
func TestRosettaHostHello(t *testing.T) {
	for _, name := range []string{"hello_nopie"} {
		root, exe := guestRoot(t, name)
		var out bytes.Buffer
		code, err := Run(context.Background(), exe, Config{Args: []string{"hello", "world"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
		if err != nil || code != 7 || !strings.Contains(out.String(), "hello from hello on Linux laboon, argv[1]=world") {
			t.Fatalf("%s: code=%d err=%v out=%q", name, code, err, out.String())
		}
	}
}

// TestRosettaHostBackstop runs a non-PIE program unrewritten in the Rosetta
// host: its first svc is an undefined instruction in the translated task, and
// the stub dies of it as the Seatbelt profile kills a raw call elsewhere.
func TestRosettaHostBackstop(t *testing.T) {
	root, exe := guestRoot(t, "hello_nopie")
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{Args: []string{"hello"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true, NoRewrite: true})
	if !errors.Is(err, ErrKilled) {
		t.Fatalf("code=%d err=%v out=%q, want ErrKilled", code, err, out.String())
	}
}

// TestRosettaHostThreads runs futexq, linked for 4 KiB pages, in the Rosetta
// host: its threads, futex queues on private and shared memory, a timed wait
// against the supervisor's clock and a signal that ends a wait.
func TestRosettaHostThreads(t *testing.T) {
	for _, args := range [][]string{{"futexq4k"}, {"futexq4k", "shared"}} {
		root, prog := guestRoot(t, args[0])
		var out bytes.Buffer
		code, err := Run(context.Background(), prog, Config{Args: args, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
		if err != nil || code != 0 || !strings.Contains(out.String(), "done fails=0") {
			t.Fatalf("%v: code=%d err=%v\n%s", args, code, err, out.String())
		}
	}
}

// TestRosettaHostExecStack runs a program that asks for an executable stack
// in the Rosetta host, where no memory is writable and executable at once:
// the trampolines it writes on its stacks run once rewritten.
func TestRosettaHostExecStack(t *testing.T) {
	root, prog := guestRoot(t, "execstack4k")
	var out bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"execstack"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
	if err != nil || code != 0 || out.String() != "execstack ok\n" {
		t.Fatalf("code=%d err=%v\n%s", code, err, out.String())
	}
}

// TestRosettaHostThreadEndsFirst runs programs whose threads end before the
// thread that made them goes on, as a loaded machine can have it: a thread's
// end unmaps its control block, which its maker must no longer touch. The
// threads are execstack's and, traced, the ptrace guest's thread and vfork
// child.
func TestRosettaHostThreadEndsFirst(t *testing.T) {
	rosettaThreadEndsHook = true
	defer func() { rosettaThreadEndsHook = false }()
	root, prog := guestRoot(t, "execstack4k")
	var out bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"execstack"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
	if err != nil || code != 0 || out.String() != "execstack ok\n" {
		t.Fatalf("execstack: code=%d err=%v\n%s", code, err, out.String())
	}
	root, exe := guestRoot(t, "ptrace")
	out.Reset()
	code, err = Run(context.Background(), exe, Config{Args: []string{exe, "events"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
	if err != nil || code != 0 || !strings.HasSuffix(out.String(), "OK\n") {
		t.Fatalf("ptrace events: code=%d err=%v out=%q", code, err, out.String())
	}
}

// TestRosettaHostForkExec runs page4k in the Rosetta host, whose fork child
// is a Rosetta host stub too, and has it exec a native program; and has a
// native program exec a non-PIE one, its fresh stub the Rosetta host's.
func TestRosettaHostForkExec(t *testing.T) {
	root, exe := guestRoot(t, "page4k+musl")
	copyGuest(t, filepath.Join(root, "hello"), "hello")
	copyGuest(t, filepath.Join(root, "argouts"), "argouts")
	copyGuest(t, filepath.Join(root, "argexec_nopie+musl"), "argexec_nopie+musl")
	for _, c := range []struct {
		exe  string
		args []string
		want []string
		code int
	}{
		{exe, []string{"page4k"}, []string{"pagesize=4096\n", "page4k fails=0"}, 0},
		{exe, []string{"page4k", "/hello", "world"}, []string{"page4k fails=0", "hello from /hello on Linux laboon, argv[1]=world"}, 7},
		{"/argouts", []string{"argouts", "exec", "/argexec_nopie+musl"}, []string{"argexec fails=0"}, 0},
	} {
		var out bytes.Buffer
		code, err := Run(context.Background(), c.exe, Config{Args: c.args, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
		ok := err == nil && code == c.code
		for _, w := range c.want {
			ok = ok && strings.Contains(out.String(), w)
		}
		if !ok {
			t.Fatalf("%v: code=%d err=%v\n%s", c.args, code, err, out.String())
		}
	}
}

// TestRosettaHostPtrace runs the ptrace guest in the Rosetta host: a tracer
// reads and sets the registers at a breakpoint's stop, and steps from it.
func TestRosettaHostPtrace(t *testing.T) {
	testPtrace(t, func(c *Config) { c.RosettaHost = true })
}

// TestRosettaHostStartSignals starts Rosetta host programs side by side while
// the supervisor's threads keep taking signals, as Go's preemption and
// SIGCHLD send them: the start of each launcher's runtime holds.
func TestRosettaHostStartSignals(t *testing.T) {
	root, exe := guestRoot(t, "hello_nopie")
	stop := make(chan struct{})
	var storm sync.WaitGroup
	storm.Add(1)
	go func() {
		defer storm.Done()
		for {
			select {
			case <-stop:
				return
			default:
				unix.Kill(os.Getpid(), unix.SIGURG)
			}
		}
	}()
	defer func() {
		close(stop)
		storm.Wait()
	}()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for range 4 * runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				var out bytes.Buffer
				code, err := Run(context.Background(), exe, Config{Args: []string{"hello", "world"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root), RosettaHost: true})
				if err != nil || code != 7 {
					errs <- fmt.Sprintf("code=%d err=%v out=%q", code, err, out.String())
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestRosettaHostEarlyKick(t *testing.T) {
	earlyKickCheck(t, "hello_nopie", true)
}

// TestRosettaHostStubsDieWithSupervisor is TestStubsDieWithSupervisor for the
// Rosetta host, whose stubs watch the lifeline from the launcher.
func TestRosettaHostStubsDieWithSupervisor(t *testing.T) {
	orphanCheck(t, 3, true, "orphans_nopie")
}

// TestRosettaHostLifelineAtStart cuts the lifeline, as the supervisor's death
// does, while a Rosetta host launcher's start waits on the supervisor: its
// exception is taken and not answered. The launcher must exit.
func TestRosettaHostLifelineAtStart(t *testing.T) {
	var stub atomic.Int64
	var cut func()
	stubSpawnHook = func(pid int) { stub.CompareAndSwap(0, int64(pid)) }
	lifelineHook = func(c func()) { cut = c }
	var exited bool
	rosettaHandoffHook = func() {
		cut()
		pid := int(stub.Load())
		if exited = exitsWithin(t, pid, 30*time.Second); !exited {
			unix.Kill(-pid, unix.SIGKILL)
			unix.Kill(pid, unix.SIGKILL)
		}
	}
	defer func() { stubSpawnHook, lifelineHook, rosettaHandoffHook = nil, nil, nil }()
	root, exe := guestRoot(t, "hello_nopie")
	code, err := Run(context.Background(), exe, Config{Args: []string{"hello"}, RootFS: HostRoot(root), RosettaHost: true})
	if !exited {
		t.Fatalf("the launcher outlived its lifeline (code=%d err=%v)", code, err)
	}
}

// TestVmReadMovedStack reads into a stack buffer from goroutines whose stack
// runs out at every depth across the call, so that it grows somewhere inside
// it: the read lands in the buffer wherever the stack has moved to.
func TestVmReadMovedStack(t *testing.T) {
	if err := initRosetta(); err != nil {
		t.Fatal(err)
	}
	want := new(uint64)
	*want = 0x1122334455667788
	src := uint64(uintptr(unsafe.Pointer(want)))
	for depth := range 1024 {
		got := make(chan uint64)
		go func() { got <- vmReadAt(depth, src) }()
		if v := <-got; v != *want {
			t.Fatalf("depth %d: read %#x, want %#x", depth, v, *want)
		}
	}
	runtime.KeepAlive(want)
}

//go:noinline
func vmReadAt(depth int, src uint64) uint64 {
	var pad [8]uint64
	if depth > 0 {
		return vmReadAt(depth-1, src) + pad[depth%8]
	}
	var v uint64
	if !vmRead(machTask, src, unsafe.Pointer(&v), 8) {
		return 0
	}
	return v
}
