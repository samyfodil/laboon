package laboon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

func openFds(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

// TestRunsLeaveNoDirectoriesOpen checks a process that runs many guests on a
// host-directory root, as laboond and laboon-mcp do, ends each run with the
// descriptors it started with.
func TestRunsLeaveNoDirectoriesOpen(t *testing.T) {
	root := t.TempDir()
	bin, err := os.ReadFile(buildGuest(t, "hello", "testdata/hello.c"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"bin", "etc", "lib", "var"} {
		os.MkdirAll(filepath.Join(root, d, "x"), 0o755)
	}
	if err := os.WriteFile(filepath.Join(root, "bin", "hello"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() {
		if code, err := Run(context.Background(), "/bin/hello", WithMount("/", hostfs.Dir(root)), WithDiscardStdio()); err != nil || code != 7 { // hello exits 7
			t.Fatalf("run: code=%d err=%v", code, err)
		}
	}
	run() // the first run opens what every run shares (the stub, the plan cache)
	n := openFds(t)
	for range 10 {
		run()
	}
	// The root's held descriptor and a run's scratch mounts are files the GC
	// closes once their run is gone; what this checks is never closed that way.
	runtime.GC()
	runtime.GC()
	if got := openFds(t) - n; got > 0 {
		t.Fatalf("10 runs left %d more descriptors open", got)
	}
}
