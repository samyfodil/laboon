package namespace

import (
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
)

// countLayer wraps an overlay layer to count the backend Lookup calls a walk
// makes — the per-component work (a host syscall per layer, for a disk-backed
// layer) that resuming a walk from a cached prefix is meant to skip.
type countLayer struct {
	FileSystem
	n *int64
}

func (c countLayer) Lookup(dir Node, name string) (Node, error) {
	atomic.AddInt64(c.n, 1)
	return c.FileSystem.Lookup(dir, name)
}

func prefixOverlay(tb testing.TB, siblings int) (*Namespace, []string, *int64, *int64) {
	lower := tb.TempDir()
	deep := filepath.Join(lower, "a/b/c/d")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		tb.Fatal(err)
	}
	paths := make([]string, siblings)
	for i := 0; i < siblings; i++ {
		name := "f" + strconv.Itoa(i)
		if err := os.WriteFile(filepath.Join(deep, name), []byte("x"), 0o644); err != nil {
			tb.Fatal(err)
		}
		paths[i] = "/a/b/c/d/" + name
	}
	var nlow, nup int64
	ofs := overlayfs.OverlayFS(countLayer{newTestDirFS(lower), &nlow}, countLayer{newTestDirFS(tb.TempDir()), &nup})
	ns := NewNamespace(ofs)
	if ns.genOf == nil {
		tb.Fatal("overlay is not generational; the resolve cache is disabled")
	}
	if _, err := ns.Resolve("/a/b/c/d", true); err != nil { // prime the shared prefix
		tb.Fatal(err)
	}
	return ns, paths, &nlow, &nup
}

// TestPrefixResume checks that resolving sibling paths under a cached directory
// resumes from that directory instead of re-looking-up the whole prefix: each
// sibling must cost about one backend lookup, not one per prefix component
// (four here, doubled across the two overlay layers).
func TestPrefixResume(t *testing.T) {
	const n = 300
	ns, paths, nlow, nup := prefixOverlay(t, n)
	atomic.StoreInt64(nlow, 0)
	atomic.StoreInt64(nup, 0)
	for _, p := range paths {
		if _, err := ns.Resolve(p, true); err != nil {
			t.Fatalf("resolve %s: %v", p, err)
		}
	}
	got := atomic.LoadInt64(nlow) + atomic.LoadInt64(nup)
	per := float64(got) / float64(n)
	t.Logf("%d sibling resolves, %d backend lookups (%.2f per resolve)", n, got, per)
	if per > 2.0 {
		t.Fatalf("prefix not resumed: %.2f backend lookups per resolve (want ~1, prefix re-walk would be ~8)", per)
	}
}

// BenchmarkSiblingResolve resolves distinct sibling paths under one deep
// directory — the cost of the shared-prefix walk a package install repeats.
func BenchmarkSiblingResolve(b *testing.B) {
	ns, paths, _, _ := prefixOverlay(b, 512)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ns.Resolve(paths[i&511], true); err != nil {
			b.Fatal(err)
		}
	}
}
