package sandbox

import "testing"

// needHvf skips a test whose guest needsHvf on a host without
// Hypervisor.framework, such as a virtual machine that does not nest it.
func needHvf(t *testing.T) {
	t.Helper()
	if !hvfAvailable() {
		t.Skip(errNoHvf)
	}
}
