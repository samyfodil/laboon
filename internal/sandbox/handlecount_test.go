package sandbox

import (
	"bufio"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// TestHandleCountStable runs testdata/handlecount.c in the image root's
// writable layer and in a host bind: over 100k opens and closes, with
// creates, renames, removes and lookups of fresh names, the second round
// leaves the supervisor's host descriptors where the first left them.
func TestHandleCountStable(t *testing.T) {
	for _, dir := range []string{"/tmp", "/bind"} {
		root, prog := guestRoot(t, "handlecount")
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		cfg := Config{
			Args:   []string{"handlecount", dir},
			RootFS: HostRoot(root),
			Mounts: []Mount{{Guest: "/bind", FS: hostfs.Dir(t.TempDir())}},
			Stdin:  inR,
			Stdout: outW,
			Stderr: outW,
		}
		type result struct {
			code int
			err  error
		}
		done := make(chan result, 1)
		go func() {
			code, err := Run(context.Background(), prog, cfg)
			outW.Close()
			done <- result{code, err}
		}()
		sc := bufio.NewScanner(outR)
		var o strings.Builder
		var counts []int
		for sc.Scan() {
			o.WriteString(sc.Text() + "\n")
			if strings.HasPrefix(sc.Text(), "round ") {
				counts = append(counts, hostDescriptors())
				inW.Write([]byte("\n"))
			}
		}
		inW.Close()
		r := <-done
		if r.err != nil || r.code != 0 || !strings.Contains(o.String(), "done fails=0") {
			t.Errorf("%s: code=%d err=%v\n%s", dir, r.code, r.err, o.String())
		}
		if len(counts) != 2 || counts[0] < 0 || counts[1] > counts[0]+16 {
			t.Errorf("%s: host descriptors after each round %v", dir, counts)
		}
		t.Logf("%s: host descriptors after each round %v", dir, counts)
	}
}
