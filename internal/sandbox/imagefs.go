//go:build darwin || windows

package sandbox

import (
	"debug/elf"
	"errors"

	"github.com/samyfodil/laboon/internal/rewrite"
)

// imageSalt names the image analysis in cache keys; change it whenever
// analyzeImageFS would give a different plan for the same file.
const imageSalt = "x86-image-fs-5"

// analyzeImageFS plans f's executable segments: recursive descent from its
// function entries, so data in its text (V8's embedded builtins, a
// .rodata sharing the segment) is never decoded as code, then a sweep of its
// executable sections for the syscalls of functions no entry names
// (rewrite.AnalyzeEntriesFS), descent following the jump tables it reads in
// the image. %fs sites in code that only another indirect branch reaches are
// left to the stub's fault handler.
func analyzeImageFS(f *elf.File, base uint64) (rewrite.Plan, error) {
	var out rewrite.Plan
	var eh, sym []uint64
	var text [][2]uint64
	entries := false
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 || p.Filesz == 0 {
			continue
		}
		if p.Vaddr+p.Filesz-base >= 1<<32 {
			return rewrite.Plan{}, errors.New("image too large for a plan")
		}
		seg := make([]byte, p.Filesz)
		if _, err := p.ReadAt(seg, 0); err != nil {
			return rewrite.Plan{}, err
		}
		if !entries {
			eh, sym = rewrite.ELFEntries(f)
			if f.Entry != 0 {
				sym = append(sym, f.Entry)
			}
			text = rewrite.ExecRanges(f)
			entries = true
		}
		var ents []int
		for _, e := range append(eh, sym...) {
			if e >= p.Vaddr && e < p.Vaddr+p.Filesz {
				ents = append(ents, int(e-p.Vaddr))
			}
		}
		sp := rewrite.AnalyzeEntriesFS(seg, ents, rewrite.SegmentRanges(text, p.Vaddr, p.Filesz), imageData(f, p.Vaddr))
		d := uint32(p.Vaddr - base)
		for _, s := range sp.Sites {
			s.Off += d
			out.Sites = append(out.Sites, s)
		}
		for _, s := range sp.FS {
			s.Off += d
			out.FS = append(out.FS, s)
		}
	}
	return out, nil
}

// imageData reads f's loaded bytes at an offset from vaddr, for the jump
// tables of the code there.
func imageData(f *elf.File, vaddr uint64) rewrite.Data {
	return func(off int64, n int) []byte {
		at := int64(vaddr) + off
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD || at < int64(p.Vaddr) || at+int64(n) > int64(p.Vaddr+p.Filesz) {
				continue
			}
			b := make([]byte, n)
			if _, err := p.ReadAt(b, at-int64(p.Vaddr)); err != nil {
				return nil
			}
			return b
		}
		return nil
	}
}
