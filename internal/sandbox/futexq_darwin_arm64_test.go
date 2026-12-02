package sandbox

import "testing"

// TestFutexQueueHvf runs futexq linked for 4 KiB pages, which the HVF stub
// runs with its own futex.
func TestFutexQueueHvf(t *testing.T) {
	needHvf(t)
	runFutexq(t, "futexq4k")
}

func TestFutexQueueSharedHvf(t *testing.T) {
	needHvf(t)
	runFutexq(t, "futexq4k", "shared")
}
