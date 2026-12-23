package overlayfs

import (
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// mergedDir builds an overlay whose directory "d" lives in both layers (lower
// has d/x and d/y; a write through the overlay copies d up), so a child lookup
// in d probes the top for whiteout/opaque markers — the only case the cache
// serves. It returns the overlay, its concrete type, and a fresh node for d.
func mergedDir(t *testing.T) (FileSystem, *overlay, Node) {
	t.Helper()
	lower, top := memfs.NewMemFS(), memfs.NewMemFS()
	dn, _ := lower.Create(lower.Root(), "d", CreateSpec{Kind: Dir, Mode: 0o755})
	writeInto(t, lower, dn, "x", "X", CreateSpec{Mode: 0o644})
	writeInto(t, lower, dn, "y", "Y", CreateSpec{Mode: 0o644})
	ov := OverlayFS(lower, top)
	dov, _ := ov.Lookup(ov.Root(), "d")
	writeInto(t, ov, dov, "z", "Z", CreateSpec{Mode: 0o644})
	dov, _ = ov.Lookup(ov.Root(), "d")
	return ov, ov.(*overlay), dov
}

// TestProbeCacheInvalidates proves the whiteout/opaque probe cache both fires
// (a repeat lookup is served without a new probe) and never serves a stale fact:
// once x is removed, the whiteout written in the same directory bumps its
// generation, so the cached "x has no whiteout" is discarded and x is gone.
func TestProbeCacheInvalidates(t *testing.T) {
	ov, f, dov := mergedDir(t)

	// First lookup of x caches the absence of its whiteout and of d's opaque
	// marker in the top; x itself resolves from the lower.
	if _, err := ov.Lookup(dov, "x"); err != nil {
		t.Fatalf("x should resolve from the lower: %v", err)
	}
	seeded := len(f.probes.ents)
	if seeded == 0 {
		t.Fatal("probe cache did not populate on a merged-directory lookup")
	}

	// A second identical lookup is served from the cache: no new entries.
	if _, err := ov.Lookup(dov, "x"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.probes.ents); n != seeded {
		t.Fatalf("second lookup grew the cache %d -> %d; expected hits", seeded, n)
	}

	// Removing x writes a whiteout and bumps d's generation, so the cached
	// "no whiteout for x" must not be trusted: x is now gone, its sibling stays.
	if err := ov.Remove(dov, "x", false); err != nil {
		t.Fatal(err)
	}
	dov, _ = ov.Lookup(ov.Root(), "d")
	if _, err := ov.Lookup(dov, "x"); err == nil {
		t.Fatal("stale probe cache: removed x still resolves")
	}
	if _, err := ov.Lookup(dov, "y"); err != nil {
		t.Fatalf("sibling y lost after invalidation: %v", err)
	}
}

// TestProbeCacheEpochFlush proves a Touch — a change the overlay cannot place,
// which moves the epoch but not a per-directory generation — discards the whole
// cache, so no fact survives an out-of-band change.
func TestProbeCacheEpochFlush(t *testing.T) {
	ov, f, dov := mergedDir(t)
	if _, err := ov.Lookup(dov, "x"); err != nil {
		t.Fatal(err)
	}
	if len(f.probes.ents) == 0 {
		t.Fatal("probe cache did not populate")
	}

	ov.(Generational).Touch()
	if _, err := ov.Lookup(dov, "x"); err != nil {
		t.Fatal(err)
	}
	if f.probes.epoch != f.Epoch() {
		t.Fatalf("cache epoch %d not realigned to overlay epoch %d after Touch", f.probes.epoch, f.Epoch())
	}
}
