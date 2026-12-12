package rewrite

import "encoding/binary"

// Data reads n bytes at off, an offset from the start of the code a
// Descender is given that may lie outside it (a jump table in .rodata), or
// returns nil when the image holds no such bytes.
type Data func(off int64, n int) []byte

// histLen bounds the instructions before an indirect jmp that jumpTable
// reads back through.
const histLen = 12

// maxCases bounds the cases a jump table is taken with.
const maxCases = 4096

// x86 register numbers jumpTable compares.
type x86reg = int

// jumpTable gives the cases of a switch dispatched by the indirect jmp at
// hist[len(hist)-1], a compiler's position-independent jump table:
//
//	cmp $N, %i        ; the bound (ja) or N+1 (jae)
//	ja/jae default
//	mov %i, %j        ; any register moves
//	lea T(%rip), %a
//	movslq (%a,%j,4), %b
//	add %a, %b
//	jmp *%b
//
// with T holding N+1 offsets from T. It returns the case targets, as offsets
// into code, or nil for anything else: an instruction between them it does
// not know, no bound, a table it cannot read, or a target outside code.
func jumpTable(code []byte, hist []int, data Data) []int {
	n := len(hist)
	if n < 4 {
		return nil
	}
	b, ok := jmpReg(code[hist[n-1]:])
	if !ok {
		return nil
	}
	a, ok := addRegs(code[hist[n-2]:], b)
	if !ok {
		return nil
	}
	idx, ok := movslq(code[hist[n-3]:], a, b)
	if !ok {
		return nil
	}
	table, haveTable := int64(0), false
	alias := map[x86reg]bool{idx: true}
	cases := -1
	for i := n - 4; i >= 0 && cases < 0; i-- {
		in := code[hist[i]:]
		if r, disp, l, ok := leaRip(in); ok {
			if r != a || haveTable || alias[r] {
				return nil
			}
			table, haveTable = int64(hist[i]+l)+int64(disp), true
			continue
		}
		if dst, src, ok := movRegReg(in); ok {
			if dst == a && !haveTable {
				return nil
			}
			if alias[dst] {
				delete(alias, dst)
				alias[src] = true
			}
			continue
		}
		if c, ok := condBound(in); ok {
			if i == 0 {
				return nil
			}
			r, imm, ok := cmpImm(code[hist[i-1]:])
			if !ok || !alias[r] || imm < 0 {
				return nil
			}
			cases = int(imm) + c
			break
		}
		return nil
	}
	if !haveTable || cases <= 0 || cases > maxCases || data == nil {
		return nil
	}
	tb := data(table, 4*cases)
	if len(tb) != 4*cases {
		return nil
	}
	out := make([]int, 0, cases)
	for k := 0; k < cases; k++ {
		t := table + int64(int32(binary.LittleEndian.Uint32(tb[4*k:])))
		if t < 0 || t >= int64(len(code)) {
			return nil
		}
		out = append(out, int(t))
	}
	return out
}

// rex splits a REX prefix at the start of b, returning it (0 for none) and
// the bytes after it.
func rex(b []byte) (byte, []byte) {
	if len(b) > 0 && b[0]&0xf0 == 0x40 {
		return b[0], b[1:]
	}
	return 0, b
}

func rexBit(r byte, bit byte) int {
	if r&bit != 0 {
		return 8
	}
	return 0
}

// jmpReg matches jmp *%r.
func jmpReg(b []byte) (x86reg, bool) {
	r, b := rex(b)
	if r&0x08 != 0 || len(b) < 2 || b[0] != 0xff || b[1]&0xf8 != 0xe0 {
		return 0, false
	}
	return int(b[1]&7) | rexBit(r, 1), true
}

// addRegs matches add %a, %dst (64-bit), returning a.
func addRegs(b []byte, dst x86reg) (x86reg, bool) {
	r, b := rex(b)
	if r&0x08 == 0 || len(b) < 2 || b[1]&0xc0 != 0xc0 {
		return 0, false
	}
	reg, rm := int(b[1]>>3&7)|rexBit(r, 4), int(b[1]&7)|rexBit(r, 1)
	switch {
	case b[0] == 0x01 && rm == dst:
		return reg, true
	case b[0] == 0x03 && reg == dst:
		return rm, true
	}
	return 0, false
}

// movslq matches movslq (%base,%index,4), %dst, returning index.
func movslq(b []byte, base, dst x86reg) (x86reg, bool) {
	r, b := rex(b)
	if r&0x08 == 0 || len(b) < 3 || b[0] != 0x63 || b[1]&0xc7 != 0x04 || b[2]>>6 != 2 {
		return 0, false
	}
	if int(b[1]>>3&7)|rexBit(r, 4) != dst || b[2]&7 == 5 || int(b[2]&7)|rexBit(r, 1) != base {
		return 0, false
	}
	idx := int(b[2]>>3&7) | rexBit(r, 2)
	if idx == 4 {
		return 0, false
	}
	return idx, true
}

// leaRip matches lea disp(%rip), %r (64-bit), returning r, disp and its length.
func leaRip(b []byte) (x86reg, int32, int, bool) {
	r, rest := rex(b)
	if r&0x08 == 0 || len(rest) < 6 || rest[0] != 0x8d || rest[1]&0xc7 != 0x05 {
		return 0, 0, 0, false
	}
	return int(rest[1]>>3&7) | rexBit(r, 4), int32(binary.LittleEndian.Uint32(rest[2:])), len(b) - len(rest) + 6, true
}

// movRegReg matches mov %src, %dst between registers, of 32 or 64 bits, or
// a zero-extending movzb/movzw from one.
func movRegReg(b []byte) (dst, src x86reg, ok bool) {
	r, b := rex(b)
	if len(b) >= 3 && b[0] == 0x0f && (b[1] == 0xb6 || b[1] == 0xb7) && b[2]&0xc0 == 0xc0 {
		if r == 0 && b[1] == 0xb6 && b[2]&4 != 0 {
			return 0, 0, false // %ah..%bh: not the low byte of a register
		}
		return int(b[2]>>3&7) | rexBit(r, 4), int(b[2]&7) | rexBit(r, 1), true
	}
	if len(b) < 2 || b[1]&0xc0 != 0xc0 {
		return 0, 0, false
	}
	reg, rm := int(b[1]>>3&7)|rexBit(r, 4), int(b[1]&7)|rexBit(r, 1)
	switch b[0] {
	case 0x89:
		return rm, reg, true
	case 0x8b:
		return reg, rm, true
	}
	return 0, 0, false
}

// condBound matches ja (the bound is the last case: 1 more case than it) or
// jae (the bound is the count: 0 more).
func condBound(b []byte) (int, bool) {
	switch {
	case len(b) >= 2 && b[0] == 0x77, len(b) >= 6 && b[0] == 0x0f && b[1] == 0x87:
		return 1, true
	case len(b) >= 2 && b[0] == 0x73, len(b) >= 6 && b[0] == 0x0f && b[1] == 0x83:
		return 0, true
	}
	return 0, false
}

// cmpImm matches cmp $imm, %r (8, 32 or 64 bits), returning r and imm.
func cmpImm(b []byte) (x86reg, int64, bool) {
	r, b := rex(b)
	if len(b) < 3 || b[1]&0xf8 != 0xf8 {
		return 0, 0, false
	}
	reg := int(b[1]&7) | rexBit(r, 1)
	switch {
	case b[0] == 0x80:
		if r == 0 && reg >= 4 {
			return 0, 0, false // %ah..%bh
		}
		return reg, int64(b[2]), true
	case b[0] == 0x83:
		return reg, int64(int8(b[2])), true
	case b[0] == 0x81 && len(b) >= 6:
		return reg, int64(int32(binary.LittleEndian.Uint32(b[2:]))), true
	}
	return 0, 0, false
}
