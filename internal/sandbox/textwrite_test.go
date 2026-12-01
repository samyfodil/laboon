package sandbox

import (
	"bytes"
	"context"
	"testing"

	"github.com/samyfodil/laboon/internal/rewrite"
)

// TestTextWrite: a program makes its own text writable, writes it (a byte
// back, then a syscall over a padding function) and runs it again: the
// written syscall is served as the guest's. The second run maps the program
// from the image the first saved, where a host keeps one (Windows).
func TestTextWrite(t *testing.T) {
	root, prog := guestRoot(t, "textwrite")
	cache := rewrite.NewCache(t.TempDir())
	for i := range 2 {
		var o bytes.Buffer
		code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"textwrite"}, Cache: cache, Stdout: &o, Stderr: &o})
		if err != nil || code != 0 || o.String() != "text written, seven()=7, written getpid ok\n" {
			t.Fatalf("run %d: code=%d err=%v\n%s", i+1, code, err, o.String())
		}
	}
}

// TestOwnSyscall: code writes a syscall into the page it runs from, in
// writable and executable memory, and the program runs it: it is served as
// the guest's, not run on the host.
func TestOwnSyscall(t *testing.T) {
	root, prog := guestRoot(t, "ownsyscall")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"ownsyscall"}, Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || o.String() != "own syscall ok\n" {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}

// TestOwnCall: code in writable and executable memory calls into its own
// page with its stack there, so the call's push is a store into the page
// that runs it.
func TestOwnCall(t *testing.T) {
	root, prog := guestRoot(t, "owncall")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"owncall"}, Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || o.String() != "own call ok\n" {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}
