package oci

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// A layer's file capabilities (security.capability, in a PAX record) survive
// Unpack on every host: the unpacked rootfs reads them back, on the file and
// on a hard link of it, and a file without one has none.
func TestUnpackFcaps(t *testing.T) {
	caps := core.Fcaps{Magic: core.FcapsRevision2 | core.FcapsEffective, Permitted: 1 << 13}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: "bin/ping", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1, Format: tar.FormatPAX,
		PAXRecords: map[string]string{core.PaxFcaps: string(caps.Bytes())}})
	tw.Write([]byte("x"))
	tw.WriteHeader(&tar.Header{Name: "bin/ping6", Typeflag: tar.TypeLink, Linkname: "bin/ping"})
	tw.WriteHeader(&tar.Header{Name: "bin/sh", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1})
	tw.Write([]byte("y"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(t.TempDir(), "rootfs")
	if err := os.Mkdir(rootfs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Unpack(&buf, rootfs, 1<<20); err != nil {
		t.Fatal(err)
	}
	fs := hostfs.RootfsDir(rootfs)
	bin, err := fs.Lookup(fs.Root(), "bin")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]core.Fcaps{"ping": caps, "ping6": caps, "sh": {}} {
		n, err := fs.Lookup(bin, name)
		if err != nil {
			t.Fatal(err)
		}
		a, err := n.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if a.Fcaps != want {
			t.Errorf("%s: capabilities %+v, want %+v", name, a.Fcaps, want)
		}
	}
}
