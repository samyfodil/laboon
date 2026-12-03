//go:build darwin || windows

package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// The pages a fault's answer names stay ready until the stub has opened
// them: a reclaim the fault sets off, which passes over every page twice when
// all were opened lately, drops other pages, never those, until the thread's
// next call lets them go.
func TestPageCacheAnswerPinned(t *testing.T) {
	const n = 4 * minPageCache
	f, err := os.Create(filepath.Join(t.TempDir(), "obj"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(n * bpage); err != nil {
		t.Fatal(err)
	}
	fs := &dfs{shared: map[core.NodeID]*shBacking{}}
	fs.pc.init(minPageCache*bpage, nil)
	sb := &shBacking{f: f, lazy: true, size: n * bpage, eof: n * bpage, pg: make([]uint8, n), pc: &fs.pc}
	sb.readyLocked(n)
	for p := range sb.pg {
		sb.pg[p] = pgReady | pgRef
	}
	fs.shared[core.NodeID{}] = sb
	g := &dguest{dfs: fs, ps: &pstate{}, mp: &memProc{backing: map[uint64]*backingRef{1: {sb: sb, refs: 1}}}}
	const at = 100
	res := g.pagerServe(1, uint64(at*bpage), pgOpRead, 0)
	if res < 0 || res&pagerBus != 0 {
		t.Fatalf("fault answered %#x", res)
	}
	lo, hi := int64(at-(res&0xffffffff)/bpage), int64(at+(res>>32)/bpage)
	if lo > at || hi <= at {
		t.Fatalf("answer [%d, %d) misses page %d", lo, hi, at)
	}
	if u := fs.pc.used.Load(); u > fs.pc.budget {
		t.Fatalf("no reclaim: %d pages held, budget %d", u, fs.pc.budget)
	}
	for p := lo; p < hi; p++ {
		if sb.pg[p]&pgReady == 0 {
			t.Fatalf("answered page %d dropped before the stub opened it", p)
		}
	}
	g.unpin()
	if len(sb.pins) != 0 {
		t.Fatalf("pins left: %v", sb.pins)
	}
}
