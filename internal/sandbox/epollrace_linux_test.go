package sandbox

import (
	"bytes"
	"context"
	"testing"
)

// TestEpollWake runs testdata/epollwake.c: a thread's blocking epoll_waits
// end on a timeout, another thread's write, an fd ready already or a signal,
// across the epolls it waits on and after they close, and waiting leaves the
// guest's epolls free to nest as deep as Linux allows.
func TestEpollWake(t *testing.T) {
	root, bin := guestRoot(t, "epollwake")
	var out bytes.Buffer
	code, err := Run(context.Background(), bin, Config{Args: []string{"epollwake"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 0 {
		t.Fatalf("code %d (testdata/epollwake.c line) err %v\n%s", code, err, out.String())
	}
}
