package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// Reclaim never drops a page a supervisor copy holds (pin): the copy opened
// it to read or store it, and a page dropped between would fail the copy.
// Let go, the page is dropped like any other clean one.
func TestPageCachePin(t *testing.T) {
	const n = 64
	f, err := os.Create(filepath.Join(t.TempDir(), "obj"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, n*bpage)
	for i := range b {
		b[i] = 'x'
	}
	if _, err := f.WriteAt(b, 0); err != nil {
		t.Fatal(err)
	}
	sb := &shBacking{f: f, lazy: true, size: n * bpage, eof: n * bpage, pg: make([]uint8, n), nready: n}
	for p := range sb.pg {
		sb.pg[p] = pgReady
	}
	g := &dguest{}
	g.pin(sb, 8, 16)
	if got := sb.reclaim(n); got != n-8 {
		t.Fatalf("dropped %d pages, want %d", got, n-8)
	}
	for p := range n {
		if ready := sb.pg[p]&pgReady != 0; ready != (p >= 8 && p < 16) {
			t.Fatalf("page %d ready %v", p, ready)
		}
	}
	if _, err := f.ReadAt(b[:bpage], 8*bpage); err != nil || b[0] != 'x' {
		t.Fatalf("pinned page lost its content: %v %q", err, b[0])
	}
	g.unpin()
	if len(sb.pins) != 0 {
		t.Fatalf("pins left: %v", sb.pins)
	}
	if got := sb.reclaim(n); got != 8 {
		t.Fatalf("dropped %d pages after unpin, want 8", got)
	}
}

// No reclaim runs while a fork window is open: the child holds the parent's
// open pages, and its stub cannot be asked to close them yet. A truncate's
// cut waits for the window to close; then the next settle drops clean pages
// down to the budget.
func TestPageCacheForkBarrier(t *testing.T) {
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
		sb.pg[p] = pgReady
	}
	fs.shared[core.NodeID{}] = sb
	fs.pc.forkBegin()
	fs.settle()
	if u := fs.pc.used.Load(); u != n {
		t.Fatalf("reclaim ran in a fork window: %d pages left of %d", u, n)
	}
	cut := false
	done := make(chan struct{})
	go func() {
		fs.pc.noForks(func() { cut = true })
		close(done)
	}()
	fs.pc.forkEnd()
	<-done
	if !cut {
		t.Fatal("a cut did not run once the window closed")
	}
	fs.settle()
	if u := fs.pc.used.Load(); u > fs.pc.budget {
		t.Fatalf("%d pages left after the window closed, budget %d", u, fs.pc.budget)
	}
}
