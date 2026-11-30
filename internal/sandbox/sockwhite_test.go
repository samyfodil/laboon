package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/core"
)

// TestSocketBindOverWhiteout runs testdata/sockwhite.c: a socket bound at a
// name the image holds, after the guest deleted it, is a new upper entry over
// the whiteout. The kept upper holds the socket and no marker for its name.
func TestSocketBindOverWhiteout(t *testing.T) {
	bin := guestPath(t, "sockwhite")
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "w", "olddir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "w", "old"), []byte("lower"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sockwhite"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	upper := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var o bytes.Buffer
	code, err := Run(ctx, "/sockwhite", Config{
		Args:   []string{"/sockwhite", "/w"},
		RootFS: HostRoot(root),
		Upper:  upper,
		Stdout: &o, Stderr: &o,
	})
	if err != nil || code != 0 || !strings.Contains(o.String(), "done fails=0") {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
	if _, err := os.Lstat(filepath.Join(upper, "w", core.WhiteoutPrefix+"old")); err == nil {
		t.Error("the kept upper still whites out the bound name")
	}
	if _, err := os.Lstat(filepath.Join(upper, "w", "old")); err != nil {
		t.Errorf("the kept upper lost the socket: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(upper, "w", core.WhiteoutPrefix+"olddir")); err != nil {
		t.Errorf("the deleted directory is not whited out in the kept upper: %v", err)
	}
}
