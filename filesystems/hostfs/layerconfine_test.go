package hostfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

// plantEscape makes top/victim holding x, and in dir a symlink esc to it, by
// absolute or relative target, as a layer or build root can come to hold one.
func plantEscape(t *testing.T, top, dir, kind string) string {
	t.Helper()
	victim := filepath.Join(top, "victim")
	if err := os.Mkdir(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victim, "x"), []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := victim
	if kind == "relative" {
		rel, err := filepath.Rel(dir, victim)
		if err != nil {
			t.Fatal(err)
		}
		target = rel
	}
	if err := os.Symlink(target, filepath.Join(dir, "esc")); err != nil {
		t.Fatal(err)
	}
	return victim
}

func checkVictim(t *testing.T, victim, op string) {
	t.Helper()
	ents, err := os.ReadDir(victim)
	if err != nil || len(ents) != 1 || ents[0].Name() != "x" {
		t.Errorf("%s changed the directory outside: %v %v", op, ents, err)
	}
	if b, err := os.ReadFile(filepath.Join(victim, "x")); err != nil || string(b) != "ORIGINAL" {
		t.Errorf("%s wrote outside: %q %v", op, b, err)
	}
}

// Every write a Layer makes stays in its directory: a symlink in it never
// carries a file, directory, whiteout, opaque marker or link to where it
// points.
func TestLayerSymlinkConfined(t *testing.T) {
	ops := map[string]func(l *Layer){
		"Put":        func(l *Layer) { l.Put("esc/f", 0o644, []byte("PLANTED")) },
		"PutOver":    func(l *Layer) { l.Put("esc/x", 0o644, []byte("PLANTED")) },
		"Mkdir":      func(l *Layer) { l.Mkdir("esc/d", 0o755) },
		"Whiteout":   func(l *Layer) { l.Whiteout("esc/w") },
		"Unwhiteout": func(l *Layer) { l.Unwhiteout("esc/x") },
		"SetOpaque":  func(l *Layer) { l.SetOpaque("esc") },
		"Special":    func(l *Layer) { l.Special("esc/s", core.Fifo, 0, 0o644) },
		"Symlink":    func(l *Layer) { l.Symlink("esc/l", "/x", 0o777) },
		"Hardlink": func(l *Layer) {
			l.Put("a", 0o644, []byte("PLANTED"))
			l.Hardlink("esc/h", "a")
		},
		"SetMode": func(l *Layer) { l.SetMode("esc/x", 0o600) },
		"DropDir": func(l *Layer) { l.DropDir("esc") },
	}
	for _, kind := range []string{"absolute", "relative"} {
		for name, op := range ops {
			t.Run(kind+"/"+name, func(t *testing.T) {
				top := t.TempDir()
				dir := filepath.Join(top, "layer")
				l, err := NewLayer(dir)
				if err != nil {
					t.Fatal(err)
				}
				victim := plantEscape(t, top, dir, kind)
				op(l)
				checkVictim(t, victim, name)
			})
		}
	}
}

// A layer never reads a file outside its directory through a symlink in it:
// not as a hardlink's source, not as a changeset's content.
func TestLayerSymlinkReadConfined(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "layer")
	l, err := NewLayer(dir)
	if err != nil {
		t.Fatal(err)
	}
	plantEscape(t, top, dir, "absolute")
	if err := l.Hardlink("h", "esc/x"); err == nil {
		t.Error("Hardlink linked a file outside the layer into it")
	}
	if b, err := l.ReadFile("esc/x"); err == nil {
		t.Errorf("ReadFile read %q outside the layer", b)
	}
}

// DiskFS's writes stay in its directory: a symlink in it never carries a
// create, write, link, rename or attribute change to where it points.
func TestDiskFSSymlinkConfined(t *testing.T) {
	ops := map[string]func(d *DiskFS, esc core.Node){
		"Create":  func(d *DiskFS, esc core.Node) { d.Create(esc, "f", core.CreateSpec{Kind: core.Reg, Mode: 0o644}) },
		"Mkdir":   func(d *DiskFS, esc core.Node) { d.Create(esc, "d", core.CreateSpec{Kind: core.Dir, Mode: 0o755}) },
		"Symlink": func(d *DiskFS, esc core.Node) { d.Create(esc, "l", core.CreateSpec{Kind: core.Symlink, Target: "/x"}) },
		"WriteFile": func(d *DiskFS, esc core.Node) {
			d.WriteFile(esc, "x", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("PLANTED"))
		},
		"Remove": func(d *DiskFS, esc core.Node) { d.Remove(esc, "x", false) },
		"Rename": func(d *DiskFS, esc core.Node) { d.Rename(esc, "x", d.Root(), "stolen") },
		"Link": func(d *DiskFS, esc core.Node) {
			if a, err := d.WriteFile(d.Root(), "a", core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte("PLANTED")); err == nil {
				d.Link(esc, "h", a)
			}
		},
		"SetAttr": func(d *DiskFS, esc core.Node) {
			x := &diskNode{fs: d, p: "esc/x", kind: core.Reg}
			mode := uint32(0o600)
			mt := int64(0)
			x.SetAttr(core.AttrUpdate{Mode: &mode, Mtime: &mt})
			if f, err := x.Open(os.O_WRONLY | os.O_TRUNC); err == nil {
				f.Close()
			}
		},
	}
	for _, kind := range []string{"absolute", "relative"} {
		for name, op := range ops {
			t.Run(kind+"/"+name, func(t *testing.T) {
				top := t.TempDir()
				dir := filepath.Join(top, "disk")
				d := NewDiskFS(dir)
				victim := plantEscape(t, top, dir, kind)
				esc, err := d.Lookup(d.Root(), "esc")
				if err != nil {
					t.Fatal(err)
				}
				op(d, esc)
				checkVictim(t, victim, name)
				if fi, err := os.Stat(filepath.Join(victim, "x")); err == nil && fi.ModTime().Unix() == 0 {
					t.Errorf("%s changed a time outside", name)
				}
			})
		}
	}
}

// CopyTree into a destination that already holds a symlink where the source
// has a directory writes nothing through it.
func TestCopyTreeConfined(t *testing.T) {
	for _, kind := range []string{"absolute", "relative"} {
		t.Run(kind, func(t *testing.T) {
			top := t.TempDir()
			src := filepath.Join(top, "src")
			if err := os.MkdirAll(filepath.Join(src, "esc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(src, "esc", "f"), []byte("PLANTED"), 0o644); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(top, "dst")
			if err := os.Mkdir(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			victim := plantEscape(t, top, dst, kind)
			CopyTree(src, dst)
			checkVictim(t, victim, "CopyTree")
		})
	}
}
