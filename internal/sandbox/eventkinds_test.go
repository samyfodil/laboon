package sandbox

import (
	"bytes"
	"context"
	"testing"
)

// TestEventKinds runs testdata/eventkinds.c: eventfd, timerfd, signalfd,
// pidfd, inotify and epoll report Linux's poll masks and triggering through
// poll and epoll, nest, and survive fork and exec as FD_CLOEXEC says.
func TestEventKinds(t *testing.T) {
	root, bin := guestRoot(t, "eventkinds")
	var out bytes.Buffer
	code, err := Run(context.Background(), bin, Config{Args: []string{"eventkinds"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 0 || !bytes.Contains(out.Bytes(), []byte("eventkinds OK")) {
		t.Fatalf("code %d (testdata/eventkinds.c line) err %v\n%s", code, err, out.String())
	}
}
