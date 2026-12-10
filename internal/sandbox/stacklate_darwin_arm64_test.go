package sandbox

import "testing"

// TestStackLateHvf runs stacklate linked for 4 KiB pages, which the HVF stub
// runs: its stack too is the initial one Linux sets up, growing on a fault
// within RLIMIT_STACK as it is then, out to a gap below it that RLIMIT_STACK
// sizes at the exec.
func TestStackLateHvf(t *testing.T) {
	needHvf(t)
	runStackGuest(t, "stacklate4k", false)
}
