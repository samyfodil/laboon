//go:build !(darwin && arm64)

package sandbox

import "testing"

// Private MAP_FIXED mappings of a non-host file whose offset is out of step
// with their address, or which share pages with their neighbours, see a
// write made before their first touch: their pages are filled on demand.
// The guest's pages are 4 KiB here; Darwin arm64 runs this guest with 16 KiB
// pages, where such a mapping is EINVAL, and its 4 KiB build under HVF
// (TestMmapLazyHvf).
func TestMmapLazyFixedFill(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(64), "LAZY-OK", "fixedfill")
}

// TestMmapLazyRemap moves mappings of a non-host file with mremap: shared
// and private, grown, and to a fixed address out of step with 16 KiB pages.
func TestMmapLazyRemap(t *testing.T) {
	runMmapGuest(t, guestPath(t, "mmaplazy"), patternFS(64), "LAZY-OK", "remap")
}

// TestMmapLazyExecHeld lets go of a shared mapping made executable and
// writable piece by piece: no page stays held writable, so a later msync
// writes each page back once, not again on the next.
func TestMmapLazyExecHeld(t *testing.T) {
	c := patternFS(8)
	runMmapGuest(t, guestPath(t, "mmaplazy"), c, "LAZY-OK", "execheld")
	checkWrittenOnce(t, c)
}
