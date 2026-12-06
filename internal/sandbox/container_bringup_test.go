package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func runC(t *testing.T, csrc, marker string) {
	t.Helper()
	root, exe := guestRoot(t, strings.TrimSuffix(csrc, ".c"))
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), marker) {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}

// umount of a mount point succeeds once then reports EINVAL (so a runtime's
// unmount-until-failure loop terminates rather than spinning).
func TestUmountSeq(t *testing.T) { runC(t, "umountseq.c", "UMOUNTSEQ-OK") }

// bpf fakes the cgroup device controller: attach is a no-op, others ENOSYS.
func TestBpfDev(t *testing.T) { runC(t, "bpfdev.c", "BPFDEV-OK") }

// A read-only bind remount refuses writes and statfs reports it, until a
// remount makes it writable; a program run from a held file of a detached
// read-only bind of /proc/self/exe (crun's self-clone) finds its
// /proc/self/exe on that read-only mount.
func TestBindExe(t *testing.T) { runC(t, "bindexe.c", "BINDEXE-OK") }
