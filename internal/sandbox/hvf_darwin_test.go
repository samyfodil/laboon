package sandbox

import "testing"

// needHvf skips a test of the hypervisor on a host without
// Hypervisor.framework, such as a virtual machine that does not nest it, and
// runs the test's guests that needsHvf there though Rosetta is present.
func needHvf(t *testing.T) {
	t.Helper()
	if !hvfAvailable() {
		t.Skip(errNoHvf)
	}
	inHvf(t)
}

// inHvf runs the test's guests that needsHvf in the hypervisor though Rosetta
// is present.
func inHvf(t testing.TB) {
	hvfHook = true
	t.Cleanup(func() { hvfHook = false })
}

// needLowGuest skips a test whose guest needsHvf on a host with neither
// Rosetta nor Hypervisor.framework.
func needLowGuest(t *testing.T) {
	t.Helper()
	if !rosettaPresent() && !hvfAvailable() {
		t.Skip(errNoHvf)
	}
}
