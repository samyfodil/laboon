package overlayfs

import (
	"sync"

	. "github.com/samyfodil/laboon/core"
)

// probeCache memoizes the whiteout and opaque marker probes the overlay makes
// against a layer that has a lower beneath it. Whether a marker is present is a
// fact about one backing directory's names; it changes only when those names
// change, which bumps the directory's generation, or, for a change the overlay
// cannot place, the epoch. An entry is served only while both still equal what
// they were when the probe ran, so a hit is indistinguishable from probing
// afresh — the same freshness a live probe gives, since a change right after
// either one is caught by the Namespace's own epoch/generation revalidation.
// Only a certain result is kept: a probe that could not tell is never cached,
// and a result whose directory was changing (ChangingGen) or moved under the
// probe is dropped rather than stored under a generation it was not observed at.
type probeCache struct {
	mu    sync.Mutex
	epoch uint64
	ents  map[probeKey]probeVal
}

// probeKey names a probe by the backing directory's identity and the marker
// name — WhiteoutPrefix+child for a whiteout, the shared OpaqueMarker for
// opacity, so one opaque entry answers for every child of the directory.
type probeKey struct {
	dir  NodeID
	name string
}

type probeVal struct {
	gen     uint64
	present bool
}

// probeCacheMax bounds the table; a full one starts over, as the host caches do.
const probeCacheMax = 1 << 14

// cachedProbe is probe, served from the cache when the backing directory dir,
// reached at the overlay path p, has not changed since name was last probed in
// it. L and dn are the layer and its directory node, exactly as probe takes.
func (f *overlay) cachedProbe(p string, dir NodeID, L FileSystem, dn Node, name string) (bool, error) {
	g := f.DirGen(p)
	key := probeKey{dir, name}
	if g != ChangingGen {
		f.probes.mu.Lock()
		if f.probes.epoch != f.Epoch() {
			f.probes.ents, f.probes.epoch = nil, f.Epoch()
		}
		v, ok := f.probes.ents[key]
		f.probes.mu.Unlock()
		if ok && v.gen == g {
			return v.present, nil
		}
	}
	present, err := probe(L, dn, name)
	if err != nil || g == ChangingGen || f.DirGen(p) != g {
		return present, err
	}
	f.probes.mu.Lock()
	if f.probes.epoch != f.Epoch() {
		f.probes.ents, f.probes.epoch = nil, f.Epoch()
	}
	if f.probes.ents == nil || len(f.probes.ents) >= probeCacheMax {
		f.probes.ents = make(map[probeKey]probeVal)
	}
	f.probes.ents[key] = probeVal{gen: g, present: present}
	f.probes.mu.Unlock()
	return present, nil
}
