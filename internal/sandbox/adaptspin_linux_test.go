package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Slow wakes, as on a busy host, must not grow the park cost without bound:
// it caps every spin, and longer spins slow the wakes further.
func TestParkCostBounded(t *testing.T) {
	ensureCalibrated()
	saved := parkCost()
	defer parkCostCy.Store(saved)
	cal := parkCalCy.Load() // the bound is on the calibration; earlier runs move the cost itself
	if cal == 0 || saved == 0 {
		t.Skip("one CPU: nothing spins")
	}
	for range 1000 {
		parkSeen(1) // a wake stamped long ago: far slower than the estimate
	}
	if got := parkCost(); got > (parkCapX+1)*cal {
		t.Fatalf("park cost grew to %d ticks, %dx its calibration of %d", got, got/cal, cal)
	}
}

// A supervisor that may run on one CPU only hands no park cost to its stubs,
// so neither side ever spins, and its guests still run, forks included.
func TestOneCPUParks(t *testing.T) {
	if prog := os.Getenv("LC_ONECPU"); prog != "" {
		if c := stubParkCost(); c != 0 {
			t.Fatalf("on %d CPU: park cost %d ticks, want 0 (park at once)", runtime.NumCPU(), c)
		}
		var out bytes.Buffer
		if code, err := Run(context.Background(), prog, Config{Stdout: &out, Stderr: os.Stderr}); err != nil || code != 0 {
			t.Fatalf("forker: exit %d, %v", code, err)
		}
		if !strings.Contains(out.String(), "exit=7") {
			t.Fatalf("forker printed %q", out.String())
		}
		return
	}
	prog := guestPath(t, "forker")
	// The child inherits the affinity of the thread that starts it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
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
	defer unix.SchedSetaffinity(0, &all)
	cmd := exec.Command(os.Args[0], "-test.run=^TestOneCPUParks$", "-test.count=1")
	cmd.Env = append(os.Environ(), "LC_ONECPU="+prog)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
