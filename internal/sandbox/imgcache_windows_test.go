package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/internal/rewrite"
	"golang.org/x/sys/windows"
)

// TestImgCacheReused: a program in the root's lower layer is saved to the
// cache directory's img store on its first run and mapped from it on the next.
func TestImgCacheReused(t *testing.T) {
	root, prog := guestRoot(t, "hello")
	dir := t.TempDir()
	run := func() {
		var o bytes.Buffer
		code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"hello"}, Cache: rewrite.NewCache(dir), Stdout: &o, Stderr: &o})
		if err != nil || code != 7 {
			t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
		}
	}
	entries := func() []string {
		ents, err := os.ReadDir(filepath.Join(dir, "img"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		return names
	}
	run()
	first := entries()
	if len(first) == 0 {
		t.Fatal("the first run saved no image")
	}
	run()
	if second := entries(); strings.Join(second, ",") != strings.Join(first, ",") {
		t.Fatalf("the second run changed the store: %v, then %v", first, second)
	}
}

// TestImgCacheMappedKept: a save of an entry a run has mapped leaves the
// file under its view. Windows drops the data of a file a rename replaces
// while a section still maps it, so the pages the run had not yet read would
// come back as zeros.
func TestImgCacheMappedKept(t *testing.T) {
	st := newImgStore(t.TempDir(), maxImgFiles, maxImgBytes)
	const view = 1 << 20
	save := func(b byte) {
		saveImage(st, imgName(0), &wimage{lo: 0x10000, hi: 0x10000 + view, bytes: bytes.Repeat([]byte{b}, view)}, view)
	}
	save(1)
	img := cachedImage(st, imgName(0))
	if img == nil {
		t.Fatal("the saved entry is not found")
	}
	defer windows.CloseHandle(img.view.sec)
	save(2)
	at, err := windows.MapViewOfFile(img.view.sec, windows.FILE_MAP_READ, 0, 0, view)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.UnmapViewOfFile(at)
	got := make([]byte, view)
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), at, &got[0], view, nil); err != nil {
		t.Fatal(err)
	}
	if i := bytes.IndexFunc(got, func(r rune) bool { return r != 1 }); i >= 0 {
		t.Fatalf("the mapped entry reads %#x at %#x after a save", got[i], i)
	}
}
