package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestKindIO runs testdata/kindio.c: a pipe, a FIFO, unix stream, datagram
// and seqpacket sockets, a loopback UDP socket and a pipe received through
// SCM_RIGHTS share one epoll set filled by a forked child, and each answers
// poll, select, FIONREAD, readv, lseek, pread, fsync, fstat and fstatfs as
// its kind does on Linux.
func TestKindIO(t *testing.T) {
	root, bin := guestRoot(t, "kindio")
	var out bytes.Buffer
	code, err := Run(context.Background(), bin, Config{Args: []string{"kindio"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 0 || !strings.Contains(out.String(), "kindio fails=0") {
		t.Fatalf("code %d err %v\n%s", code, err, out.String())
	}
}

// TestKinds checks the kinds of open file not covered elsewhere against
// Linux's behaviour (testdata/kinds.c).
func TestKinds(t *testing.T) {
	root, bin := guestRoot(t, "kinds")
	var out bytes.Buffer
	code, err := Run(context.Background(), bin, Config{Args: []string{"kinds"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 0 || !strings.Contains(out.String(), "kinds fails=0") {
		t.Fatalf("code %d err %v\n%s", code, err, out.String())
	}
}

// TestPipeTimes: a pipe's write sets its mtime and ctime, a read its atime,
// on the inode both ends share (testdata/pipetimes.c).
func TestPipeTimes(t *testing.T) { runC(t, "pipetimes.c", "ALL OK") }
