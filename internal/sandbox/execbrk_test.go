package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// An image exec'd in place under a memory cap can map memory before its
// first brk: the old image's break is not counted as still mapped
// (testdata/execbrk.c).
func TestExecBrkMemCap(t *testing.T) {
	for _, name := range []string{"execbrk", "execbrk+musl"} {
		t.Run(name, func(t *testing.T) {
			root, prog := guestRoot(t, name)
			var out bytes.Buffer
			code, err := Run(context.Background(), prog, Config{RootFS: HostRoot(root), Args: []string{prog}, Stdout: &out, Stderr: &out, MaxBytes: 256 << 20})
			if err != nil || code != 0 || !strings.Contains(out.String(), "execbrk ok") {
				t.Fatalf("exit %d err %v:\n%s", code, err, out.String())
			}
		})
	}
}
