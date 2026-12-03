package sandbox

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/samyfodil/laboon/internal/rewrite"
)

// imageMemfds counts the supervisor's open patched-image memfds.
func imageMemfds(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		if l, _ := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); strings.HasPrefix(l, "/memfd:laboon-image") {
			n++
		}
	}
	return n
}

// TestPatchedFileOutlivesTable checks a load keeps its patched file open after
// the prepared table starts over, and its release then closes it.
func TestPatchedFileOutlivesTable(t *testing.T) {
	before := imageMemfds(t)
	s := &runInfo{}
	key := func(i int) preparedKey { return preparedKey{rewrite.FileID{Ino: uint64(i) + 1}} }
	s.keepPrepared(key(0), &image{patches: []patch{{0, []byte{1}}}})
	fd, err := unix.MemfdCreate("laboon-image", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	p := s.images[key(0)].patched
	p.once.Do(func() { p.f = os.NewFile(uintptr(fd), "laboon-image") })
	load := s.prepared(key(0))
	if load.patched != p {
		t.Fatal("the load did not reference the patched file")
	}
	for i := 1; i <= maxPrepared; i++ {
		s.keepPrepared(key(i), &image{})
	}
	if _, kept := s.images[key(0)]; kept {
		t.Fatal("the table did not start over")
	}
	if n := imageMemfds(t) - before; n != 1 {
		t.Fatalf("%d patched files open while a load maps one, want 1", n)
	}
	if s.prepared(key(0)) != nil {
		t.Fatal("a dropped image is still prepared")
	}
	load.release()
	if n := imageMemfds(t) - before; n != 0 {
		t.Fatalf("%d patched files open after the last load released its image", n)
	}
	if p.acquire() {
		t.Fatal("a closed patched file was referenced again")
	}
}

// TestPatchedImageShared checks a program a run loads again maps from one
// patched file, kept while the run lasts and closed when it ends.
func TestPatchedImageShared(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "tmp"), 0o777); err != nil {
		t.Fatal(err)
	}
	withBusybox(t, root)
	before := imageMemfds(t)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inR.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := Run(context.Background(), "/bin/busybox", Config{
			Args:   []string{"sh", "-c", "/bin/busybox echo one; /bin/busybox echo two; /bin/busybox head -c1"},
			Stdin:  inR,
			Stdout: outW, Stderr: outW, RootFS: HostRoot(root),
		})
		outW.Close()
		done <- result{code, err}
	}()
	lines := bufio.NewReader(outR)
	for _, want := range []string{"one\n", "two\n"} {
		if got, err := lines.ReadString('\n'); got != want {
			inW.Close()
			t.Fatalf("got %q (%v), want %q", got, err, want)
		}
	}
	if n := imageMemfds(t) - before; n != 1 {
		inW.Close()
		t.Fatalf("%d patched image files while the run loads busybox again, want 1", n)
	}
	inW.Write([]byte("x"))
	inW.Close()
	rest, _ := io.ReadAll(lines)
	r := <-done
	if r.err != nil || r.code != 0 || string(rest) != "x" {
		t.Fatalf("code=%d err=%v rest=%q", r.code, r.err, rest)
	}
	if n := imageMemfds(t) - before; n != 0 {
		t.Fatalf("%d patched image files still open after the run", n)
	}
}
