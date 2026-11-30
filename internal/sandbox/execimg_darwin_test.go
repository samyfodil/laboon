//go:build darwin

package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestExecImageSource: a program with no host file reaches the stub as its
// bytes over a pipe, with nothing written to the run's temp dir; a host
// program is the run's clone of its host object.
func TestExecImageSource(t *testing.T) {
	img := bytes.Repeat([]byte("\x7fELF-image-"), 9000)
	open := func(fs core.FileSystem) progOpen {
		n, err := fs.Lookup(fs.Root(), "prog")
		if err != nil {
			t.Fatal(err)
		}
		f, err := n.Open(os.O_RDONLY)
		if err != nil {
			t.Fatal(err)
		}
		return progOpen{f: f, node: n, own: true}
	}
	tmp := t.TempDir()
	lc := func() []string {
		m, err := filepath.Glob(filepath.Join(tmp, "lc-exec-*"))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	mem := memfs.NewMemFS()
	if _, err := mem.(core.WriteFileSystem).WriteFile(mem.Root(), "prog", core.CreateSpec{Kind: core.Reg, Mode: 0o755}, img); err != nil {
		t.Fatal(err)
	}
	s, err := openExecSrc(tmp, open(mem), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.release()
	if s.clone != "" || len(lc()) != 0 {
		t.Fatalf("memfs program spilled: clone=%q files=%v", s.clone, lc())
	}
	l := imgLink{base: stubImageFd}
	tok, err := l.add(&s)
	if err != nil || !strings.HasPrefix(tok, "fd:5:") || len(l.files) != 1 {
		t.Fatalf("tok=%q err=%v files=%d", tok, err, len(l.files))
	}
	r := l.files[0]
	l.files[0] = nil
	l.pipes[0].r = nil
	l.commit()
	got, err := readAllClose(r)
	if err != nil || !bytes.Equal(got, img) {
		t.Fatalf("pipe carried %d bytes (err %v), want %d", len(got), err, len(img))
	}
	l.done()

	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "prog"), img, 0o755); err != nil {
		t.Fatal(err)
	}
	hs, err := openExecSrc(tmp, open(hostfs.NewHostDirFS(host, hostfs.NewRawHostFS(host))), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.release()
	if hs.clone == "" || len(lc()) != 1 {
		t.Fatalf("host program not cloned: clone=%q files=%v", hs.clone, lc())
	}
	if b, err := os.ReadFile(hs.clone); err != nil || !bytes.Equal(b, img) {
		t.Fatalf("clone differs: %v", err)
	}
	h, err := hs.head()
	if err != nil || !bytes.Equal(h, img[:binprmBuf]) {
		t.Fatalf("head: %v", err)
	}
}

func readAllClose(f *os.File) ([]byte, error) {
	defer f.Close()
	var b bytes.Buffer
	_, err := b.ReadFrom(f)
	return b.Bytes(), err
}
