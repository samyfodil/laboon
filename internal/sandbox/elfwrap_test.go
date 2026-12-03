//go:build darwin || linux || windows

package sandbox

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/samyfodil/laboon/internal/rewrite"
)

// elf64 builds a little ELF64 file of the host's machine with the given
// program headers (type, flags, off, vaddr, filesz, memsz) and size bytes.
func elf64(typ elf.Type, size int, phs ...[6]uint64) []byte {
	b := make([]byte, max(size, 64+56*len(phs)))
	copy(b, elf.ELFMAG)
	b[4], b[5], b[6] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(b[16:], uint16(typ))
	le.PutUint16(b[18:], uint16(elfMachine))
	le.PutUint32(b[20:], uint32(elf.EV_CURRENT))
	le.PutUint64(b[24:], 0x400000) // entry
	le.PutUint64(b[32:], 64)       // phoff
	le.PutUint16(b[52:], 64)       // ehsize
	le.PutUint16(b[54:], 56)       // phentsize
	le.PutUint16(b[56:], uint16(len(phs)))
	for i, p := range phs {
		o := 64 + 56*i
		le.PutUint32(b[o:], uint32(p[0]))
		le.PutUint32(b[o+4:], uint32(p[1]))
		le.PutUint64(b[o+8:], p[2])
		le.PutUint64(b[o+16:], p[3])
		le.PutUint64(b[o+24:], p[3])
		le.PutUint64(b[o+32:], p[4])
		le.PutUint64(b[o+40:], p[5])
		le.PutUint64(b[o+48:], 0x1000)
	}
	return b
}

// wrapELF has a PT_LOAD at 0x7f0000000000 whose memsz carries its end past
// 2^64 to 0x1000: the image's bounds then cover only the first segment.
func wrapELF() []byte {
	const r, rw = uint64(elf.PF_R), uint64(elf.PF_R | elf.PF_W)
	at := uint64(0x7f0000000000)
	return elf64(elf.ET_EXEC, 0x2000,
		[6]uint64{uint64(elf.PT_LOAD), r, 0, 0x400000, 0x100, 0x1000},
		[6]uint64{uint64(elf.PT_LOAD), rw, 0x1000, at, 0x1000, -at + 0x1000},
	)
}

// The macOS stub maps the image computeSitesFile vets, with no bounds of its own.
func TestComputeSitesSegmentWrap(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "wrap")
	if err := os.WriteFile(p, wrapELF(), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := computeSitesFile(rewrite.NewCache(filepath.Join(d, "cache")), f, fi); err == nil {
		t.Fatal("computeSitesFile accepted a segment that wraps the address space")
	}
}
