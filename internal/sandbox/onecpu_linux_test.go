package sandbox

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// stubSpin is the park cost the stubs are handed.
func stubSpin() uint64 { return stubParkCost() }

// pinOneCPU confines the calling thread, and so the processes it starts, to
// one CPU until the returned func runs.
func pinOneCPU(t *testing.T) func() {
	runtime.LockOSThread()
	var all, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &all); err != nil {
		t.Fatal(err)
	}
	for i := range 1024 {
		if all.IsSet(i) {
			one.Set(i)
			break
		}
	}
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		t.Fatal(err)
	}
	return func() {
		unix.SchedSetaffinity(0, &all)
		runtime.UnlockOSThread()
	}
}
