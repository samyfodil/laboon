package hostfs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLayerIdentsRefuseReparse: a layer file's identity, and a lower
// directory's listing, are read from handles opened below the layer
// directory, so a junction or directory symlink in the way leads nowhere.
func TestLayerIdentsRefuseReparse(t *testing.T) {
	for _, kind := range []string{"junction", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root, outside := walkTree(t)
			link := filepath.Join(root, "j")
			if kind == "junction" {
				junction(t, link, filepath.Join(outside, "b"))
			} else {
				dirSymlink(t, link, filepath.Join(outside, "b"))
			}
			ids := newLayerIdents(root)
			defer ids.close()
			in := filepath.Join(root, "a", "b", "f")
			fi, err := os.Lstat(in)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, ok := ids.fileIdent(in, fi); !ok {
				t.Fatalf("fileIdent(%s) failed inside the layer", in)
			}
			if dev, ino := ids.pathDevIno(in, fi); dev == 0 && ino == 0 {
				t.Fatalf("pathDevIno(%s) failed inside the layer", in)
			}
			through := filepath.Join(link, "f")
			if _, _, ok := ids.fileIdent(through, fi); ok {
				t.Errorf("fileIdent(%s) crossed the %s", through, kind)
			}
			if dev, ino := ids.pathDevIno(through, fi); dev != 0 || ino != 0 {
				t.Errorf("pathDevIno(%s) crossed the %s", through, kind)
			}
			fs := &WinFS{rootAbs: root}
			fs.addAnchor(root, false)
			defer fs.closeAnchors()
			if ents := fs.dirList(filepath.Join(root, "a", "b")); len(ents) < 3 {
				t.Errorf("dirList inside the layer: %v", ents)
			}
			if ents := fs.dirList(link); len(ents) != 0 {
				t.Errorf("dirList listed through the %s: %v", kind, ents)
			}
		})
	}
}
