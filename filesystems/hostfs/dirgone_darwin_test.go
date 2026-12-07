package hostfs

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

func openDirGone(t *testing.T, p string) func() bool {
	t.Helper()
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	return func() bool { return dirGone(uintptr(fd), darwinRdev(uint64(uint32(st.Dev))), st.Ino) }
}

// TestDirGone: a directory removed, or renamed over, is gone; one moved, or
// exchanged with a sibling over and over while it is asked, is not.
func TestDirGone(t *testing.T) {
	root := t.TempDir()
	mk := func(names ...string) {
		for _, n := range names {
			if err := os.Mkdir(filepath.Join(root, n), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("removed", "over", "with", "moved", "into", "a", "b")
	removed := openDirGone(t, filepath.Join(root, "removed"))
	over := openDirGone(t, filepath.Join(root, "over"))
	moved := openDirGone(t, filepath.Join(root, "moved"))
	a := openDirGone(t, filepath.Join(root, "a"))
	if err := os.Remove(filepath.Join(root, "removed")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Rename(filepath.Join(root, "with"), filepath.Join(root, "over")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "moved"), filepath.Join(root, "into", "moved")); err != nil {
		t.Fatal(err)
	}
	if !removed() || !over() || moved() || a() {
		t.Fatalf("gone: removed %v, renamed over %v, moved %v, live %v", removed(), over(), moved(), a())
	}

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		pa, pb := filepath.Join(root, "a"), filepath.Join(root, "b")
		for !stop.Load() {
			unix.RenamexNp(pa, pb, unix.RENAME_SWAP)
		}
	}()
	gone := 0
	for range 100000 {
		if a() {
			gone++
		}
	}
	stop.Store(true)
	<-done
	if gone != 0 {
		t.Fatalf("a directory exchanged with its sibling read as gone %d times", gone)
	}
}
