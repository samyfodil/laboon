package sandbox

import (
	"bytes"
	"context"
	"testing"
)

// TestExecStackHvf: execstack linked for 4 KiB pages, which the HVF stub
// runs.
func TestExecStackHvf(t *testing.T) {
	needHvf(t)
	root, prog := guestRoot(t, "execstack4k")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"execstack"}, Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || o.String() != "execstack ok\n" {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}
