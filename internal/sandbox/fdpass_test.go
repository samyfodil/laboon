package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// TestFdPass runs testdata/fdpass.c: SCM_RIGHTS hands over the sender's open
// file description (offset, status flags shared) in one process and across
// fork, over socketpairs and named sockets; fds beyond the receiver's
// control space are closed with MSG_CTRUNC, as are those queued on a socket
// that goes before they are received. It also checks a pipe's FIONREAD and
// poll and its F_GETPIPE_SZ and F_SETPIPE_SZ.
func TestFdPass(t *testing.T) {
	root, bin := guestRoot(t, "fdpass")
	var out bytes.Buffer
	code, err := Run(context.Background(), bin, Config{Args: []string{"fdpass"}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
	if err != nil || code != 0 || !strings.Contains(out.String(), "fdpass fails=0") {
		t.Fatalf("code %d err %v\n%s", code, err, out.String())
	}
}

// TestHostPipePeek gives the guest a host pipe as stdin: what waits in it is
// counted by FIONREAD and reported by poll, before and between reads, and
// its writer's close is POLLHUP then end of file.
func TestHostPipePeek(t *testing.T) {
	root, bin := guestRoot(t, "fdpass")
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inW.WriteString("hello"); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			got.WriteString(sc.Text() + "\n")
			if sc.Text() == "ready" {
				inW.WriteString("x")
				inW.Close()
			}
		}
	}()
	code, err := Run(context.Background(), bin, Config{Args: []string{"fdpass", "stdin"}, Stdin: inR, Stdout: outW, Stderr: outW, RootFS: HostRoot(root)})
	inR.Close()
	outW.Close()
	<-done
	if err != nil || code != 0 || !strings.Contains(got.String(), "fdpass stdin fails=0") {
		t.Fatalf("code %d err %v\n%s", code, err, got.String())
	}
}
