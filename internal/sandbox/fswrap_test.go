package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/harden"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
)

// runFswrap runs the fswrap guest from an in-memory root, whose statfs no
// host directory reports, with fsys mounted at /w unless it is nil.
func runFswrap(t *testing.T, fsys core.FileSystem, args ...string) {
	t.Helper()
	root, exe := guestRoot(t, "fswrap")
	mem := memfs.NewMemFS()
	mirrorToMem(t, mem, root)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cfg := Config{Args: append([]string{exe}, args...), RootFS: mem}
	if fsys != nil {
		cfg.Mounts = []Mount{{Guest: "/w", FS: fsys}}
	}
	var out bytes.Buffer
	cfg.Stdout, cfg.Stderr = &out, &out
	code, err := Run(ctx, exe, cfg)
	if err != nil || code != 0 || !strings.Contains(out.String(), "FSWRAP-OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// renameat2's exchange and statfs reach the host directory under a hardened
// mount, as under a plain one.
func TestHardenedMountPassesOn(t *testing.T) {
	host := t.TempDir()
	dir := hostfs.Dir(host)
	st, err := dir.(core.StatFSer).StatFS(dir.Root())
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d:%x:%x", st.Blocks, st.Fsid[0], st.Fsid[1])
	runFswrap(t, harden.HardenFS(dir, harden.WithConfinedLinks(), harden.WithNoDevice()), "harden", "/w", strconv.FormatUint(st.Type, 16), want)
	if fi, err := os.Stat(filepath.Join(host, "a")); err != nil || !fi.IsDir() {
		t.Errorf("host a after the exchange: %v %v, want the directory", fi, err)
	}
}

// A read-only host mount reads and follows its symlinks, and refuses every
// change through each capability it passes on.
func TestReadOnlyMountPassesOn(t *testing.T) {
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "f"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(host, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, "d", "g"), []byte("g"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := hostfs.Dir(host)
	if _, err := dir.Create(dir.Root(), "l", core.CreateSpec{Kind: core.Symlink, Target: "d"}); err != nil {
		t.Fatal(err)
	}
	runFswrap(t, readonly.ReadOnly(dir), "ro", "/w")
	if b, err := os.ReadFile(filepath.Join(host, "f")); err != nil || string(b) != "data" {
		t.Errorf("host f: %q %v", b, err)
	}
	ents, err := os.ReadDir(host)
	if err != nil || len(ents) != 3 {
		t.Errorf("host entries: %v %v, want f, d and l", ents, err)
	}
}

// The symlinks of a tmpfs the guest remounts read-only, and of a read-only
// bind of it, resolve: the read-only filesystem shows a symlink as one, not
// as a magic link to itself.
func TestReadOnlyRemountFollowsLinks(t *testing.T) {
	runFswrap(t, nil, "remount")
}
