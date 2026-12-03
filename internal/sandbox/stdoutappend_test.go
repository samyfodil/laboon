package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A run's stdout that is a host file opened O_APPEND (a shell's >>) is an
// append description to the guest too: copy_file_range to it gives EBADF and
// sendfile EINVAL, as on Linux, rather than EIO, and pwrite appends.
func TestStdoutAppend(t *testing.T) {
	root, exe := guestRoot(t, "stdoutappend")
	p := filepath.Join(t.TempDir(), "out")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var errb bytes.Buffer
	code, err := Run(context.Background(), exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: f, Stderr: &errb})
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v stderr=%q", code, err, errb.String())
	}
	if b, _ := os.ReadFile(p); string(b) != "APW" {
		t.Fatalf("stdout = %q, want %q", b, "APW")
	}
}
