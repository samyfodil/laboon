package hostfs

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/overlayfs"
)

// realDir is a fresh temporary directory by a path without symlinks, as the
// sandbox resolves its layer directories (macOS's temp directory is reached
// through /var, a symlink).
func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// hostUnion is the guest root a sandbox composes over a host image: the image
// directory as the read-only lower, a host directory as the writable upper,
// one metadata store between them.
func hostUnion(t *testing.T, lowerDir, upperDir string) core.FileSystem {
	t.Helper()
	h := NewHostFS(lowerDir, upperDir, realDir(t))
	store := core.NewMetaStore()
	lower := NewHostDirFS(lowerDir, h)
	lower.SetMeta(store)
	lower.LoadSidecar()
	up := NewHostDirFS(upperDir, h)
	up.SetConfine(true)
	up.SetMeta(store)
	up.LoadSidecar()
	return overlayfs.OverlayFS(lower, up)
}

// A socket bound at a name a deletion whited out replaces the whiteout, as
// overlayfs makes a new upper entry over a whiteout: the name is the socket,
// listed once, reachable, and the upper holds no marker for it.
func TestSocketBindOverWhiteout(t *testing.T) {
	lowerDir, upperDir := realDir(t), realDir(t)
	if err := os.MkdirAll(filepath.Join(lowerDir, "w", "olddir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lowerDir, "w", "old"), []byte("lower"), 0o644); err != nil {
		t.Fatal(err)
	}
	ov := hostUnion(t, lowerDir, upperDir)
	sfs, ok := ov.(core.SocketFS)
	if !ok {
		t.Fatal("the union holds no sockets")
	}
	for _, name := range []string{"old", "olddir"} {
		// A union node is a snapshot of its layers' nodes: the walk is redone
		// after each change, as the Namespace redoes it.
		w := lookup(t, ov, "w")
		if err := ov.Remove(w, name, name == "olddir"); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
		marker := filepath.Join(upperDir, "w", core.WhiteoutPrefix+name)
		if _, err := os.Lstat(marker); err != nil {
			t.Fatalf("remove %s left no whiteout: %v", name, err)
		}
		var ln net.Listener
		n, err := sfs.BindSocket(w, name, func(addr string) error {
			var err error
			ln, err = net.Listen("unix", addr)
			return err
		})
		if err != nil {
			t.Fatalf("bind %s: %v", name, err)
		}
		defer ln.Close()
		w = lookup(t, ov, "w")
		if n.Kind() != core.Socket {
			t.Errorf("%s is a %v after the bind, not a socket", name, n.Kind())
		}
		if _, err := os.Lstat(marker); err == nil {
			t.Errorf("the whiteout of %s outlived the bind", name)
		}
		c, err := ov.Lookup(w, name)
		if err != nil || c.Kind() != core.Socket {
			t.Fatalf("lookup %s after the bind: %v %v", name, c, err)
		}
		if err := sfs.ReachSocket(c, func(addr string) error {
			conn, err := net.Dial("unix", addr)
			if err == nil {
				conn.Close()
			}
			return err
		}); err != nil {
			t.Errorf("connect %s: %v", name, err)
		}
	}
	ents, err := ov.ReadDir(lookup(t, ov, "w"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range ents {
		seen[e.Name]++
		if strings.HasPrefix(e.Name, core.WhiteoutPrefix) {
			t.Errorf("readdir lists the marker %s", e.Name)
		}
	}
	if seen["old"] != 1 || seen["olddir"] != 1 {
		t.Errorf("readdir lists %v", ents)
	}
}

// Persisting the union writes its upper's in-memory guest metadata to the
// upper's sidecar, so a union over the kept upper reads it back.
func TestUnionPersistUpper(t *testing.T) {
	lowerDir, upperDir := realDir(t), realDir(t)
	ov := hostUnion(t, lowerDir, upperDir)
	if _, err := ov.Create(ov.Root(), "owned", core.CreateSpec{Kind: core.Reg, Mode: 0o640, Uid: 1000, Gid: 1001}); err != nil {
		t.Fatal(err)
	}
	if err := core.Persist(ov); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(upperDir, core.MetaFileName)); err != nil {
		t.Fatalf("no sidecar in the upper: %v", err)
	}
	again := NewHostDirFS(upperDir, NewHostFS(upperDir, "", ""))
	again.LoadSidecar()
	a, err := lookup(t, again, "owned").Stat()
	if err != nil || a.Uid != 1000 || a.Gid != 1001 {
		t.Errorf("the kept upper reads owned as %+v %v", a, err)
	}
}

// A host directory bound as a union's writable top keeps its guest metadata
// in memory only, as a bind's host files are all it has: persisting the union
// writes no sidecar into the host directory.
func TestUnionPersistHostBind(t *testing.T) {
	lowerDir, bindDir := realDir(t), realDir(t)
	lower := NewHostDirFS(lowerDir, NewHostFS(lowerDir, "", ""))
	ov := overlayfs.OverlayFS(lower, Dir(bindDir))
	if _, err := ov.Create(ov.Root(), "owned", core.CreateSpec{Kind: core.Reg, Mode: 0o640, Uid: 1000, Gid: 1001}); err != nil {
		t.Fatal(err)
	}
	if err := core.Persist(ov); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(bindDir, core.MetaFileName)); err == nil {
		t.Error("persisting the union wrote a sidecar into the bound host directory")
	}
}
