package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Reclaim leaves the open lazy pages of an address space mid-fork, and of a
// fork child whose host process does not run yet, open and their content
// kept: the child's host pages are the parent's at the host fork, whatever
// its copy of the page states says.
func TestPageCacheForkWindow(t *testing.T) {
	const n = 16
	f, err := os.Create(filepath.Join(t.TempDir(), "obj"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(n * bpage); err != nil {
		t.Fatal(err)
	}
	for _, mid := range []bool{true, false} {
		sb := &shBacking{f: f, lazy: true, size: n * bpage, eof: n * bpage, pg: make([]uint8, n), nready: n}
		for p := range sb.pg {
			sb.pg[p] = pgReady
		}
		m := newMemProc(1)
		st := make([]uint8, n)
		for i := range st {
			st[i] = mpFull
		}
		m.shMaps = []shMap{{lo: 0x10000, hi: 0x10000 + n*uint64(bpage), sb: sb, prot: unix.PROT_READ, priv: true, st: st}}
		if mid {
			m.hopP.Store(&hop{})
			m.forker = &dguest{}
		}
		sb.addUser(m)
		if got := sb.reclaim(n); got != 0 {
			t.Fatalf("mid-fork %v: dropped %d pages", mid, got)
		}
		for i, s := range m.shMaps[0].st {
			if s != mpFull {
				t.Fatalf("mid-fork %v: page %d closed", mid, i)
			}
		}
	}
}
