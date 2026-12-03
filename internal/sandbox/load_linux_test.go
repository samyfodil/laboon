package sandbox

import (
	"debug/elf"
	"testing"
)

func loaderGuest() *dguest {
	return &dguest{dfs: &dfs{run: &runInfo{}}, cfg: Config{NoRewrite: true}}
}

// checkImage is the loader's address-space invariant: every segment lies,
// without wrapping, inside [lo, hi) and clear of the stub's range.
func checkImage(t *testing.T, img *image) {
	t.Helper()
	for _, s := range img.segs {
		end := s.addr + s.memsz
		if end < s.addr {
			t.Fatalf("segment %#x+%#x wraps the address space", s.addr, s.memsz)
		}
		if s.addr < stubHi && end > stubLo {
			t.Fatalf("segment [%#x, %#x) overlaps the stub [%#x, %#x)", s.addr, end, stubLo, stubHi)
		}
		if s.addr < img.lo || end > img.hi {
			t.Fatalf("segment [%#x, %#x) outside the image [%#x, %#x)", s.addr, end, img.lo, img.hi)
		}
	}
}

// A PT_LOAD whose p_memsz wraps vaddr+memsz past 2^64 makes the image's hi
// bound small, so the stub-overlap check passes while mapSegments maps the
// segment's file bytes MAP_FIXED at its vaddr: here, the stub's first page.
func TestPrepareELFMemszWrap(t *testing.T) {
	const r, rw = uint64(elf.PF_R), uint64(elf.PF_R | elf.PF_W)
	for name, data := range map[string][]byte{
		"stub": elf64(elf.ET_EXEC, 0x2000,
			[6]uint64{uint64(elf.PT_LOAD), r, 0, 0x400000, 0x100, 0x1000},
			[6]uint64{uint64(elf.PT_LOAD), rw, 0x1000, stubLo, 0x1000, -stubLo + 0x1000},
		),
		"high": wrapELF(),
	} {
		img, err := loaderGuest().prepareELF(&progFile{data: data}, 0)
		if err == nil {
			checkImage(t, img)
			t.Errorf("%s: prepareELF accepted a segment that wraps the address space", name)
		}
	}
}

func FuzzPrepareELF(f *testing.F) {
	const r, rx, rw = uint64(elf.PF_R), uint64(elf.PF_R | elf.PF_X), uint64(elf.PF_R | elf.PF_W)
	f.Add(elf64(elf.ET_EXEC, 0x2000,
		[6]uint64{uint64(elf.PT_LOAD), r, 0, 0x400000, 0x100, 0x1000},
		[6]uint64{uint64(elf.PT_LOAD), rw, 0x1000, 0x401000, 0x1000, 0x3000},
	))
	f.Add(elf64(elf.ET_DYN, 0x2000,
		[6]uint64{uint64(elf.PT_PHDR), r, 64, 64, 112, 112},
		[6]uint64{uint64(elf.PT_LOAD), rx, 0, 0, 0x2000, 0x2000},
	))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		img, err := loaderGuest().prepareELF(&progFile{data: data}, 0x555555554000)
		if err != nil {
			return
		}
		checkImage(t, img)
	})
}
