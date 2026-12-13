package overlayfs

import (
	"io"
	"os"
	"testing"

	. "github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// TestOverlayOverDiskSnapshot runs a helper's overlay on a snapshot of a
// shared DiskFS layer that a long-lived overlay keeps changing: the helper
// sees the layer as it was, whiteouts included, and its own writes stay in
// its own upper.
func TestOverlayOverDiskSnapshot(t *testing.T) {
	image := memfs.NewMemFS()
	etc, _ := image.Create(image.Root(), "etc", CreateSpec{Kind: Dir, Mode: 0o755})
	WriteFile(image, etc, "os-release", CreateSpec{Kind: Reg, Mode: 0o644}, []byte("image"))
	WriteFile(image, etc, "motd", CreateSpec{Kind: Reg, Mode: 0o644}, []byte("hello"))
	lower := readonly.ReadOnly(image)

	shared := hostfs.NewDiskFS(t.TempDir())
	main := OverlayFS(lower, shared)
	ov := func(fs FileSystem, p ...string) Node {
		n := fs.Root()
		for _, name := range p {
			var err error
			if n, err = fs.Lookup(n, name); err != nil {
				return nil
			}
		}
		return n
	}
	bin, err := main.Create(main.Root(), "bin", CreateSpec{Kind: Dir, Mode: 0o755})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(main, bin, "python3", CreateSpec{Kind: Reg, Mode: 0o755}, []byte("py")); err != nil {
		t.Fatal(err)
	}
	if err := main.Remove(ov(main, "etc"), "motd", false); err != nil {
		t.Fatal(err)
	}

	snap, err := shared.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	helper := OverlayFS(lower, snap, hostfs.NewDiskFS(t.TempDir()))

	if err := main.Remove(ov(main, "bin"), "python3", false); err != nil {
		t.Fatal(err)
	}
	WriteFile(main, ov(main, "bin"), "ruby", CreateSpec{Kind: Reg, Mode: 0o755}, []byte("rb"))
	WriteFile(main, ov(main, "etc"), "os-release", CreateSpec{Kind: Reg, Mode: 0o644}, []byte("changed"))
	WriteFile(helper, ov(helper, "etc"), "helper", CreateSpec{Kind: Reg, Mode: 0o644}, []byte("mine"))

	read := func(fs FileSystem, p ...string) string {
		n := ov(fs, p...)
		if n == nil {
			return "<none>"
		}
		f, err := n.Open(os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		b := make([]byte, 64)
		k, err := f.ReadAt(b, 0)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		return string(b[:k])
	}
	for _, c := range []struct {
		fs   FileSystem
		p    []string
		want string
	}{
		{helper, []string{"bin", "python3"}, "py"},
		{helper, []string{"bin", "ruby"}, "<none>"},
		{helper, []string{"etc", "motd"}, "<none>"},
		{helper, []string{"etc", "os-release"}, "image"},
		{helper, []string{"etc", "helper"}, "mine"},
		{main, []string{"bin", "python3"}, "<none>"},
		{main, []string{"etc", "os-release"}, "changed"},
		{main, []string{"etc", "helper"}, "<none>"},
	} {
		if got := read(c.fs, c.p...); got != c.want {
			who := "helper"
			if c.fs == main {
				who = "main"
			}
			t.Errorf("%s %v = %q, want %q", who, c.p, got, c.want)
		}
	}
}
