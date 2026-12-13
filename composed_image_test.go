package laboon

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/quota"
	"github.com/samyfodil/laboon/oci"
)

// TestComposedImageRoot proves a root composed over a pulled image, as
// Overlay(ReadOnly(RootfsDir(image)), upper) with a DiskFS or MemFS upper, is
// the image's root from the first run: its symlinks are links (alpine's
// /bin/sh), the libraries one run copies into the upper the next loads, and a
// quota on the upper caps it.
func TestComposedImageRoot(t *testing.T) {
	if os.Getenv("LABOON_NET_TESTS") == "" {
		t.Skip("set LABOON_NET_TESTS=1 to pull from Docker Hub")
	}
	ctx := context.Background()
	img, err := oci.Pull(ctx, "alpine:3.20", oci.Options{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, root FileSystem, script string) string {
		t.Helper()
		var out bytes.Buffer
		code, err := Run(ctx, "/bin/sh", WithArgs("-c", script), WithEnv(img.Config.Env...), WithMount("/", root), WithStdout(&out), WithStderr(&out))
		if err != nil || code != 0 {
			t.Fatalf("%s: exit %d, %v: %s", script, code, err, out.String())
		}
		return out.String()
	}
	const copyLibs = `mkdir /libs && cp /sbin/apk $(/lib/ld-musl-*.so.1 --list /sbin/apk 2>&1 | awk '/=>/{print $3}') /libs/`
	for name, upper := range map[string]func() FileSystem{
		"libraries":       func() FileSystem { return NewDiskFS(t.TempDir()) },
		"libraries+memfs": NewMemFS,
	} {
		t.Run(name, func(t *testing.T) {
			root := Overlay(ReadOnly(hostfs.RootfsDir(img.Root)), upper())
			run(t, root, copyLibs)
			if out := run(t, root, "LD_LIBRARY_PATH=/libs /libs/apk --version"); !strings.HasPrefix(out, "apk-tools ") {
				t.Fatalf("apk over the libraries copied: %q", out)
			}
		})
	}
	t.Run("quota", func(t *testing.T) {
		q, err := quota.Wrap(NewDiskFS(t.TempDir()), quota.Options{Bytes: 32 << 20})
		if err != nil {
			t.Fatal(err)
		}
		root := Overlay(ReadOnly(hostfs.RootfsDir(img.Root)), q)
		out := run(t, root, "dd if=/dev/zero of=/a bs=1M count=24 2>/dev/null; dd if=/dev/zero of=/b bs=1M count=24 2>/dev/null; stat -c %s /a /b")
		if out != "25165824\n8388608\n" {
			t.Fatalf("24 MiB and 24 MiB into a 32 MiB quota: sizes %q, want 25165824 and 8388608", out)
		}
	})
}
