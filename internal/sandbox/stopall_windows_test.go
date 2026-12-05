package sandbox

import (
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// A job-control stop suspends every thread of the process before it waits
// for any to stop, so on a loaded host its cost is the slowest thread's wait,
// not the sum of all of theirs. A thread it cannot suspend is not waited for.
func TestStopAllSuspendsFirst(t *testing.T) {
	var steps []string
	suspend := func(h windows.Handle) bool {
		steps = append(steps, "suspend")
		return h != 2
	}
	await := func(h windows.Handle) {
		steps = append(steps, "await")
		if h == 2 {
			t.Errorf("waited for thread %d, which was not suspended", h)
		}
	}
	ok := stopAll([]windows.Handle{1, 2, 3, 4}, suspend, await)
	if want := []bool{true, false, true, true}; !slices.Equal(ok, want) {
		t.Fatalf("suspended %v, want %v", ok, want)
	}
	want := []string{"suspend", "suspend", "suspend", "suspend", "await", "await", "await"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %v, want %v", steps, want)
	}
}
