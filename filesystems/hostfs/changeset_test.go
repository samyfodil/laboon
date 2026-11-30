package hostfs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func TestChangeSetClosesEachFile(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l, err := NewLayer(dir)
	if err != nil {
		t.Fatal(err)
	}
	var prev *os.File
	seen := 0
	err = l.ChangeSet().Walk(func(ch Change, r io.Reader) error {
		if prev != nil {
			if _, err := prev.ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) {
				t.Errorf("file before %s still open: %v", ch.Path, err)
			}
			prev = nil
		}
		if ch.Attr.Kind == core.Reg {
			seen++
			f, ok := r.(*os.File)
			if !ok {
				t.Fatalf("%s: content is %T", ch.Path, r)
			}
			prev = f
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 3 {
		t.Fatalf("saw %d files", seen)
	}
	if prev != nil {
		if _, err := prev.ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) {
			t.Errorf("last file still open after Walk: %v", err)
		}
	}
}
