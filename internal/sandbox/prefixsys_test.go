package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"testing"
)

// TestPrefixedSyscall runs testdata/prefixsys.c, whose x86-64 writes carry
// prefixes. On macOS an arm64 supervisor also hosts its x86-64 build.
func TestPrefixedSyscall(t *testing.T) {
	names := []string{"prefixsys"}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		names = append(names, "prefixsys+x64")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			root, exe := guestRoot(t, name)
			var o bytes.Buffer
			code, err := Run(context.Background(), exe, Config{Args: []string{exe}, Stdout: &o, Stderr: &o, RootFS: HostRoot(root)})
			if err != nil || code != 0 || o.String() != "prefixsys ok\n" {
				t.Fatalf("code=%d err=%v out=%q", code, err, o.String())
			}
		})
	}
}
