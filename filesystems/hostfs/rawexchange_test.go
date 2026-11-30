package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRawExchange proves RENAME_EXCHANGE swaps a file and a directory on a
// raw backend, one with no work directory, and leaves no other name behind.
func TestRawExchange(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, d := filepath.Join(root, "a"), filepath.Join(root, "d")
	if err := os.WriteFile(a, []byte("A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(d, "e"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs := NewRawHostFS(root)
	if err := fs.hRename(a, d, true); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(a, "e")); err != nil || !fi.IsDir() {
		t.Fatalf("a/e after the exchange: %v", err)
	}
	if b, err := os.ReadFile(d); err != nil || string(b) != "A" {
		t.Fatalf("d after the exchange = %q, %v", b, err)
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("root holds %v", names)
	}
}
