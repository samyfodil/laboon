package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

// deepHost makes a file 8 directories below a fresh root and returns the root
// and the file's host path.
func deepHost(b *testing.B) (string, string) {
	root := b.TempDir()
	dir := root
	for i := 0; i < 8; i++ {
		dir = filepath.Join(dir, "d")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.Fatal(err)
	}
	leaf := filepath.Join(dir, "leaf")
	if err := os.WriteFile(leaf, []byte("x"), 0o644); err != nil {
		b.Fatal(err)
	}
	return root, leaf
}

// BenchmarkHLstatDeep stats a file 8 directories below the backend's root.
func BenchmarkHLstatDeep(b *testing.B) {
	root, leaf := deepHost(b)
	fs := NewRawHostFS(root)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := fs.hLstat(leaf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkHOpenDeep opens and closes a file 8 directories below the root.
func BenchmarkHOpenDeep(b *testing.B) {
	root, leaf := deepHost(b)
	fs := NewRawHostFS(root)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f, err := fs.hOpen(leaf, os.O_RDONLY, 0)
		if err != nil {
			b.Fatal(err)
		}
		f.Close()
	}
}
