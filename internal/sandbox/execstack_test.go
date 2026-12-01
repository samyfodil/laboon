package sandbox

import (
	"bytes"
	"context"
	"testing"
)

// TestExecStack: a program that asks for an executable stack runs code it
// writes on the stack, its initial one and a thread's.
func TestExecStack(t *testing.T) {
	root, prog := guestRoot(t, "execstack")
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{"execstack"}, Stdout: &o, Stderr: &o})
	if err != nil || code != 0 || o.String() != "execstack ok\n" {
		t.Fatalf("code=%d err=%v\n%s", code, err, o.String())
	}
}
