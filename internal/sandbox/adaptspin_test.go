package sandbox

import "testing"

// Slow wakes, as on a busy host, must not grow the park cost without bound:
// it caps every spin, and longer spins slow the wakes further.
func TestParkCostBounded(t *testing.T) {
	savedCal, savedCost := parkCalCy.Load(), parkCostCy.Load()
	defer func() {
		parkCalCy.Store(savedCal)
		parkCostCy.Store(savedCost)
	}()
	const cal = 10000
	parkCalCy.Store(cal)
	parkCostCy.Store(cal)
	for range 1000 {
		parkSeen(1) // a wake stamped long ago: far slower than the estimate
	}
	if got := parkCost(); got < parkCapX*cal || got > (parkCapX+1)*cal {
		t.Fatalf("park cost went to %d ticks from a calibration of %d, want it held at about %dx", got, cal, parkCapX)
	}
}
