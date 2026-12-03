//go:build linux || windows

package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// TestOneCPUParks: a supervisor that may run on one CPU only polls for no
// reply and hands its stubs no polling either, and its guests still run, forks
// included. macOS has no CPU affinity, so a process there cannot be confined
// to one CPU of a multi-core host.
func TestOneCPUParks(t *testing.T) {
	if root := os.Getenv("LC_ONECPU_ROOT"); root != "" {
		if spin != 0 || stubSpin() != 0 {
			t.Fatalf("on %d CPU: spin %d, stub %d; want 0 (sleep at once)", runtime.NumCPU(), spin, stubSpin())
		}
		prog := os.Getenv("LC_ONECPU_PROG")
		var out bytes.Buffer
		if code, err := Run(context.Background(), prog, Config{Args: []string{prog}, RootFS: HostRoot(root), Stdout: &out, Stderr: os.Stderr}); err != nil || code != 0 {
			t.Fatalf("forker: exit %d, %v", code, err)
		}
		if !strings.Contains(out.String(), "exit=7") {
			t.Fatalf("forker printed %q", out.String())
		}
		return
	}
	root, prog := guestRoot(t, "forker")
	restore := pinOneCPU(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestOneCPUParks$", "-test.count=1")
	cmd.Env = append(os.Environ(), "LC_ONECPU_ROOT="+root, "LC_ONECPU_PROG="+prog)
	out, err := cmd.CombinedOutput()
	restore()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
