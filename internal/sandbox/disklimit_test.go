package sandbox

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
)

// TestMaxDisk checks that Config.MaxDisk holds the run's writable root layer:
// a write past it is ENOSPC, an unlinked file gives its room back once no
// descriptor holds it, empty files and sparse sizes count, statfs of / reports
// the cap, and a tmpfs mount and a memfd draw on the same disk. A mapped file,
// shared or private, keeps its blocks after its last name and descriptor go,
// until its last mapping, moved, in any process, is unmapped or mapped over.
// Adapted from PR #36.
func TestMaxDisk(t *testing.T) {
	root, exe := guestRoot(t, "diskcap")
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{RootFS: HostRoot(root), Args: []string{exe}, Stdout: &out, Stderr: &out, MaxDisk: 8 << 20})
	s := out.String()
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%q", code, err, s)
	}
	// The file gets the cap but what the root, /tmp, /dev, /dev/shm and the
	// file itself take, a block each.
	if !regexp.MustCompile(`/tmp/a: 81[0-9]{2} KiB, then No space left on device`).MatchString(s) {
		t.Errorf("want /tmp/a to fill to just under 8 MiB, then ENOSPC:\n%s", s)
	}
	for _, want := range []string{
		"refill same",
		"with 4 MiB held unlinked: less",
		"after closing it: same",
		"then No space left on device\nftruncate 1 TiB: No space left on device",
		"statfs /: bsize 4096 blocks 2048",
		"tmpfs shares the disk: yes",
		"memfd: bounded, then No space left on device",
		"after closing them: same",
		"/tmp/m mapped unlinked: less, unmapped: same",
		"/tmp/m forked mapped unlinked: less, unmapped: same",
		"/tmp/m private mapped unlinked: less, unmapped: same",
		"/tmp/m moved mapped unlinked: less, unmapped: same",
		"/tmp/m over mapped unlinked: less, unmapped: same",
		"/mnt/m mapped unlinked: less, unmapped: same",
		"memfd mapped unlinked: less, unmapped: same",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("want %q in:\n%s", want, s)
		}
	}
}
