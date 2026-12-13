package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/oci"
)

// initDirRoot is a busybox root holding /work/sub, a symlink /link to it and a
// regular file /afile, unpacked as an image layer is on every host.
func initDirRoot(t *testing.T) string {
	t.Helper()
	var img bytes.Buffer
	tw := tar.NewWriter(&img)
	for _, h := range []*tar.Header{
		{Name: "work/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "work/sub/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "work/sub", Mode: 0o777},
		{Name: "afile", Typeflag: tar.TypeReg, Mode: 0o644},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "rootfs")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := oci.Unpack(&img, root, 1<<30); err != nil {
		t.Fatal(err)
	}
	withBusybox(t, root)
	return root
}

// TestInitDir checks that Config.Dir is the first process's working directory
// on every platform: relative paths resolve against it, a symlink to a
// directory is followed as chdir follows it, and a missing directory or a file
// fails the run as docker fails its --workdir.
func TestInitDir(t *testing.T) {
	needLowGuest(t)
	root := initDirRoot(t)
	for _, tc := range []struct{ dir, want string }{
		{"", "/"},
		{"/work/sub", "/work/sub"},
		{"work/sub/", "/work/sub"},
		{"/link", "/work/sub"},
	} {
		upper := t.TempDir()
		var o bytes.Buffer
		code, err := Run(context.Background(), "/bin/busybox", Config{
			Args:   []string{"sh", "-c", "/bin/busybox pwd -P && echo made > rel.txt"},
			Dir:    tc.dir,
			Stdout: &o, Stderr: &o,
			RootFS: HostRoot(root), Upper: upper,
		})
		if err != nil || code != 0 {
			t.Fatalf("Dir %q: code=%d err=%v out=%q", tc.dir, code, err, o.String())
		}
		if got := strings.TrimSpace(o.String()); got != tc.want {
			t.Errorf("Dir %q: pwd = %q, want %q", tc.dir, got, tc.want)
		}
		if _, err := os.Stat(filepath.Join(upper, filepath.FromSlash(tc.want), "rel.txt")); err != nil {
			t.Errorf("Dir %q: relative write did not land in %s: %v", tc.dir, tc.want, err)
		}
	}
	for _, dir := range []string{"/missing", "/afile"} {
		var o bytes.Buffer
		code, err := Run(context.Background(), "/bin/busybox", Config{
			Args: []string{"true"}, Dir: dir, Stdout: &o, Stderr: &o, RootFS: HostRoot(root),
		})
		if err == nil {
			t.Errorf("Dir %q: ran (code %d), want an error", dir, code)
		}
	}
}
