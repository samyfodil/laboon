//go:build linux || darwin

package hostfs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

const layerBenchFiles = 2048

// layerBench is an overlay's two layers as a run makes them on unix: the
// lower root on the cached host backend and the upper an OwnedDir, each a
// 4-deep directory holding layerBenchFiles files. handles puts the lower on a
// backend that pins its objects instead.
func layerBench(b *testing.B, handles bool) (lower, upper *HostDirFS) { return layerBenchT(b, handles) }

func layerBenchT(b testing.TB, handles bool) (lower, upper *HostDirFS) {
	root, up := b.TempDir(), b.TempDir()
	for _, r := range []string{root, up} {
		dir := filepath.Join(r, "a", "b", "c", "d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		for i := range layerBenchFiles {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprint("f", i)), nil, 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	if handles {
		return NewHostDirFS(root, NewRawHostFS(root)), NewOwnedDir(up).HostDirFS
	}
	return NewHostDirFS(root, NewHostFS(root, up, "")), NewOwnedDir(up).HostDirFS
}

func benchWalk(b *testing.B, f *HostDirFS, names ...string) core.Node {
	n := f.Root()
	for _, name := range names {
		c, err := f.Lookup(n, name)
		if err != nil {
			b.Fatal(err)
		}
		n = c
	}
	return n
}

// benchColdStat looks up and stats each file of a warm directory once: the
// cost of a name the run has not reached yet.
func benchColdStat(b *testing.B, upperLayer, handles bool) {
	var f *HostDirFS
	var dir core.Node
	for i := 0; i < b.N; i++ {
		if i%layerBenchFiles == 0 {
			b.StopTimer()
			lo, up := layerBench(b, handles)
			if f = lo; upperLayer {
				f = up
			}
			dir = benchWalk(b, f, "a", "b", "c", "d")
			b.StartTimer()
		}
		n, err := f.Lookup(dir, fmt.Sprint("f", i%layerBenchFiles))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := n.Stat(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLayerColdStatLower(b *testing.B)        { benchColdStat(b, false, false) }
func BenchmarkLayerColdStatLowerHandles(b *testing.B) { benchColdStat(b, false, true) }
func BenchmarkLayerColdStatUpper(b *testing.B)        { benchColdStat(b, true, false) }

// BenchmarkLayerCreateUpper creates, closes and removes a file in a directory
// of the upper layer.
func BenchmarkLayerCreateUpper(b *testing.B) {
	_, up := layerBench(b, false)
	dir := benchWalk(b, up, "a", "b", "c", "d")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := up.Create(dir, "new", core.CreateSpec{Kind: core.Reg, Mode: 0o644})
		if err != nil {
			b.Fatal(err)
		}
		fl, err := n.Open(os.O_RDWR)
		if err != nil {
			b.Fatal(err)
		}
		fl.Close()
		if err := up.Remove(dir, "new", false); err != nil {
			b.Fatal(err)
		}
	}
}
