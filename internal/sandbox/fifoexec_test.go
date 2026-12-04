package sandbox

import (
	"bytes"
	"context"
	"os"
	"testing"
)

// TestFifoWriterExecEnd: a reader waiting on a FIFO whose writer is an exec'd
// program's stdout sees the data and then end-of-file when that program
// exits. The writer reads a line from the run's stdin before it writes and
// another before it exits, and each line is sent only once the reader (pid 1,
// cat) has found the FIFO empty and is about to wait, so the writer goes while
// the reader waits.
func TestFifoWriterExecEnd(t *testing.T) {
	root := alpineRoot(t)
	in, feed, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer feed.Close()
	readParkHook = func(g *dguest) {
		if g.pid == 1 {
			feed.Write([]byte("\n"))
		}
	}
	defer func() { readParkHook = nil }()
	var out, errb bytes.Buffer
	code, err := Run(context.Background(), "/bin/sh", Config{
		RootFS: HostRoot(root),
		Args:   []string{"sh", "-c", "exec 3<&0; mkfifo /tmp/f; sh -c 'read x <&3; echo hi; read x <&3' > /tmp/f & exec cat /tmp/f"},
		Env:    []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"},
		Stdin:  in,
		Stdout: &out,
		Stderr: &errb,
	})
	if err != nil || code != 0 || out.String() != "hi\n" {
		t.Fatalf("code %d err %v stdout %q stderr %q; want 0 and \"hi\\n\"", code, err, out.String(), errb.String())
	}
}
