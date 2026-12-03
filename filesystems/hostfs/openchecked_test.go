package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOpenActsOnCheckedNode opens nodes of a layer reached by path after
// another object took their names: the open finds that its name reaches
// another object and opens nothing, and a truncating open leaves that object
// whole.
func TestOpenActsOnCheckedNode(t *testing.T) {
	dir := realDir(t)
	f := NewHostDirFS(dir, NewHostFS(dir, "", ""))
	for _, name := range []string{"dev", "reg"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dev, err := f.Lookup(f.Root(), "dev")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := f.Lookup(f.Root(), "reg")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dev", "reg"} {
		imp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(imp, []byte("impostor"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(imp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if h, err := dev.Open(os.O_RDONLY); err == nil {
		h.Close()
		t.Error("opened the object that took the name of the node checked")
	}
	if h, err := reg.Open(os.O_WRONLY | os.O_TRUNC); err == nil {
		h.Close()
		t.Error("opened the object that took the name of the node checked for truncation")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "reg")); err != nil || string(b) != "impostor" {
		t.Errorf("the object that took the name: %q %v", b, err)
	}
}
