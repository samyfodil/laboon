package rewrite

import (
	"encoding/binary"
	"slices"
	"testing"
)

// switchCode is a function dispatching on esi through a table of n cases at
// tableAt (code-relative) the way GCC emits one, each case an %fs load.
func switchCode(n int, tableAt int, jae bool) (code []byte, cases []int) {
	code = []byte{
		0x83, 0xfe, byte(n - 1), // cmp $n-1, %esi
		0x77, 0x00, // ja default (patched below)
		0x89, 0xf1, // mov %esi, %ecx
		0x48, 0x8d, 0x3d, 0, 0, 0, 0, // lea T(%rip), %rdi
		0x48, 0x63, 0x14, 0x8f, // movslq (%rdi,%rcx,4), %rdx
		0x48, 0x01, 0xfa, // add %rdi, %rdx
		0xff, 0xe2, // jmp *%rdx
	}
	if jae {
		code[2], code[3] = byte(n), 0x73
	}
	binary.LittleEndian.PutUint32(code[10:], uint32(int32(tableAt-14)))
	for range n {
		cases = append(cases, len(code))
		code = append(code, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0xc3) // mov %fs:0x28, %rax; ret
	}
	code[4] = byte(len(code) - 5)
	code = append(code, 0xc3) // default: ret
	return code, cases
}

func tableData(code []byte, tableAt int, cases []int) Data {
	tb := make([]byte, 4*len(cases))
	for i, c := range cases {
		binary.LittleEndian.PutUint32(tb[4*i:], uint32(int32(c-tableAt)))
	}
	return func(off int64, n int) []byte {
		if off != int64(tableAt) || n > len(tb) {
			return nil
		}
		return tb[:n]
	}
}

func fsOffsets(p Plan) []int {
	var out []int
	for _, s := range p.FS {
		out = append(out, int(s.Off))
	}
	return out
}

// Descent follows a jump table out of code into its cases, and only with
// its bound.
func TestJumpTable(t *testing.T) {
	for _, jae := range []bool{false, true} {
		code, cases := switchCode(5, 0x10000, jae)
		got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases)))
		if !slices.Equal(got, cases) {
			t.Errorf("jae=%v: %%fs sites %v, want %v", jae, got, cases)
		}
		if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, nil)); len(got) != 0 {
			t.Errorf("jae=%v: without the image's data: %v", jae, got)
		}
	}

	// No bound: the table's length is unknown, so it is not read.
	code, cases := switchCode(3, 0x10000, false)
	code[0], code[1], code[2] = 0x89, 0xf6, 0x90 // mov %esi, %esi; nop
	code[3], code[4] = 0x90, 0x90
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases))); len(got) != 0 {
		t.Errorf("unbounded: %v", got)
	}

	// The bound on another register than the index bounds nothing.
	code, cases = switchCode(3, 0x10000, false)
	code[1] = 0xff // cmp $2, %edi
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases))); len(got) != 0 {
		t.Errorf("bound on another register: %v", got)
	}

	// The index moved from another register after the compare is not bounded.
	code, cases = switchCode(3, 0x10000, false)
	code[5], code[6] = 0x89, 0xf9 // mov %edi, %ecx
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases))); len(got) != 0 {
		t.Errorf("index from another register: %v", got)
	}

	// A case outside the code drops the table.
	code, cases = switchCode(3, 0x10000, false)
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, append(cases[:2], len(code)+64)))); len(got) != 0 {
		t.Errorf("case out of code: %v", got)
	}
}

// A byte compare bounds a byte index zero-extended into the index register,
// as clang emits for a switch on a uint8_t (cmp $N, %sil; movzbl %sil, %ecx).
func TestJumpTableByte(t *testing.T) {
	build := func(bound []byte) ([]byte, []int) {
		code := append(slices.Clone(bound),
			0x77, 0, // ja default
			0x40, 0x0f, 0xb6, 0xce, // movzbl %sil, %ecx
			0x48, 0x8d, 0x3d, 0, 0, 0, 0, // lea T(%rip), %rdi
			0x48, 0x63, 0x14, 0x8f, // movslq (%rdi,%rcx,4), %rdx
			0x48, 0x01, 0xfa, // add %rdi, %rdx
			0xff, 0xe2) // jmp *%rdx
		lea := len(bound) + 6
		binary.LittleEndian.PutUint32(code[lea+3:], uint32(int32(0x10000-(lea+7))))
		var cases []int
		for range 4 {
			cases = append(cases, len(code))
			code = append(code, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0xc3)
		}
		code[len(bound)+1] = byte(len(code) - (len(bound) + 2))
		return append(code, 0xc3), cases
	}
	code, cases := build([]byte{0x40, 0x80, 0xfe, 3}) // cmp $3, %sil
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases))); !slices.Equal(got, cases) {
		t.Errorf("%%fs sites %v, want %v", got, cases)
	}

	// Without REX, byte register 6 is %dh, which bounds nothing about %sil.
	code, cases = build([]byte{0x90, 0x80, 0xfe, 3}) // nop; cmp $3, %dh
	if got := fsOffsets(AnalyzeEntriesFS(code, []int{0}, nil, tableData(code, 0x10000, cases))); len(got) != 0 {
		t.Errorf("a high-byte bound: %v", got)
	}
}
