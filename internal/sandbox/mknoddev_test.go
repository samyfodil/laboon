package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// The memory devices, synthetic or mknod'd, are served by the supervisor as
// Linux's mem and random drivers: reads, writes, seeks, mappings, sendfile and
// splice, and the errors of what they do not support.
func TestMemDev(t *testing.T) { runC(t, "memdev.c", "MEMDEV-OK") }

// Root can mknod the standard character devices; they stat as char specials
// with the right number and open to the host device's behavior.
func TestMknodDev(t *testing.T) {
	root, exe := guestRoot(t, "mknoddev")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "MKNODDEV-OK") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}
