package sandbox

import (
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// stat by path sees the size a write into a live shared backing gave the
// file, as fstat does.
func TestMmapSharedPathStat(t *testing.T) {
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	runMmapGuest(t, mmapGuestBin(t), mem, "MMAP-OK", "pathstat")
}

// A read-only MAP_SHARED mapping of a non-host file maps the shared backing:
// later writes show through it, a page past the end raises SIGBUS, and it can
// be made writable only through a descriptor open for writing.
func TestMmapSharedReadOnly(t *testing.T) {
	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	runMmapGuest(t, mmapGuestBin(t), mem, "MMAP-OK", "readonly")
	if got := memReadAt(t, mem, "f", 20, 6); string(got) != "STORED" {
		t.Fatalf("offset 20 = %q, want the mapping store STORED written back", got)
	}
}
