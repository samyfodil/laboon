package hostfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/samyfodil/laboon/core"
)

func isENXIO(err error) bool {
	var ce core.Errno
	return errors.Is(err, syscall.ENXIO) || errors.As(err, &ce) && ce == 6
}

// TestFileAllocateHoles: a host file reserves, punches and reports its holes
// as Linux's fallocate and lseek SEEK_DATA/SEEK_HOLE do.
func TestFileAllocateHoles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fs := Dir(dir)
	n, err := fs.Lookup(fs.Root(), "f")
	if err != nil {
		t.Fatal(err)
	}
	f, err := n.Open(os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a, ok := f.(core.Allocator)
	if !ok {
		t.Fatal("host file is not a core.Allocator")
	}
	h, ok := f.(core.HoleSeeker)
	if !ok {
		t.Fatal("host file is not a core.HoleSeeker")
	}
	const size = 1 << 20
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	d := bytes.Repeat([]byte("D"), 8192)
	if _, err := f.WriteAt(d, 512<<10); err != nil {
		t.Fatal(err)
	}
	sz := func() int64 {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	at := func(off int64) byte {
		b := []byte{1}
		if _, err := f.ReadAt(b, off); err != nil {
			t.Fatal(err)
		}
		return b[0]
	}

	if p, err := h.SeekData(0); err != nil || p < 0 || p > 512<<10 {
		t.Errorf("SeekData(0) = %d, %v", p, err)
	}
	if p, err := h.SeekData(512 << 10); err != nil || p != 512<<10 {
		t.Errorf("SeekData(data) = %d, %v", p, err)
	}
	if p, err := h.SeekHole(512 << 10); err != nil || p < 512<<10+8192 || p > size {
		t.Errorf("SeekHole(data) = %d, %v", p, err)
	}
	if _, err := h.SeekData(size); !isENXIO(err) {
		t.Errorf("SeekData(end) err = %v, want ENXIO", err)
	}
	if _, err := h.SeekHole(size); !isENXIO(err) {
		t.Errorf("SeekHole(end) err = %v, want ENXIO", err)
	}

	if err := a.PunchHole(512<<10, 4096); err != nil {
		t.Fatal(err)
	}
	if at(512<<10) != 0 || at(512<<10+4095) != 0 || at(512<<10+4096) != 'D' || sz() != size {
		t.Errorf("block punch: %d %d %d size %d", at(512<<10), at(512<<10+4095), at(512<<10+4096), sz())
	}
	if err := a.PunchHole(512<<10+4096+10, 100); err != nil {
		t.Fatal(err)
	}
	if at(512<<10+4096+9) != 'D' || at(512<<10+4096+10) != 0 || at(512<<10+4096+109) != 0 || at(512<<10+4096+110) != 'D' {
		t.Errorf("partial punch: %d %d %d %d", at(512<<10+4096+9), at(512<<10+4096+10), at(512<<10+4096+109), at(512<<10+4096+110))
	}
	if err := a.PunchHole(size-10, 4096); err != nil || sz() != size {
		t.Errorf("punch past the end: size %d, %v", sz(), err)
	}
	if err := a.Allocate(0, 4096, false); err != nil || sz() != size {
		t.Errorf("allocate inside: size %d, %v", sz(), err)
	}
	if err := a.Allocate(size, 4096, true); err != nil || sz() != size {
		t.Errorf("keep-size allocate: size %d, %v", sz(), err)
	}
	if err := a.Allocate(size, 4096, false); err != nil || sz() != size+4096 {
		t.Errorf("allocate: size %d, %v", sz(), err)
	}
	if at(size+4095) != 0 {
		t.Errorf("allocated byte %d", at(size+4095))
	}
}

// TestInheritedSeekKeepsOffset: asking an inherited file where its data and
// holes are leaves the offset it shares with its owner where it was.
func TestInheritedSeekKeepsOffset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, bytes.Repeat([]byte("x"), 100), 0o644); err != nil {
		t.Fatal(err)
	}
	own, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	nf, err := dupOf(own)
	if err != nil {
		t.Fatal(err)
	}
	f := Inherited(nf)
	defer f.Close()
	if _, err := own.Seek(10, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	h, ok := f.(core.HoleSeeker)
	if !ok {
		t.Fatal("inherited file is not a core.HoleSeeker")
	}
	if p, err := h.SeekData(20); err != nil || p != 20 {
		t.Errorf("SeekData(20) = %d, %v", p, err)
	}
	if p, err := h.SeekHole(20); err != nil || p != 100 {
		t.Errorf("SeekHole(20) = %d, %v", p, err)
	}
	if pos, err := own.Seek(0, io.SeekCurrent); err != nil || pos != 10 {
		t.Errorf("owner's offset = %d, %v; want 10", pos, err)
	}
}
