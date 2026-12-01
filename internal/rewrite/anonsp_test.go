package rewrite

import (
	"encoding/binary"
	"testing"
)

// A page of code made at run time that moves the stack into memory of its
// own choosing is told apart from one that only adjusts the stack it has.
func TestAnonSetsSP(t *testing.T) {
	page := func(code []byte) []byte { return append(code, make([]byte, 4096-len(code))...) }
	for _, c := range []struct {
		name string
		code []byte
		want bool
	}{
		// mov %rsp,%r11; lea 0xff0(%rdi),%rsp; call 1f; mov %r11,%rsp; ret; 1: mov $42,%eax; ret
		{"switch", []byte{0x49, 0x89, 0xe3, 0x48, 0x8d, 0xa7, 0xf0, 0x0f, 0, 0, 0xe8, 4, 0, 0, 0, 0x4c, 0x89, 0xdc, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3}, true},
		// push %rbp; mov %rsp,%rbp; sub $16,%rsp; lea -8(%rbp),%rsp; mov %rbp,%rsp; pop %rbp; ret
		{"frame", []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x8d, 0x65, 0xf8, 0x48, 0x89, 0xec, 0x5d, 0xc3}, false},
	} {
		if _, _, got := AnonPlan(page(c.code), []int{0}); got != c.want {
			t.Errorf("x86-64 %s: setsSP %v, want %v", c.name, got, c.want)
		}
	}
	a64 := func(ws ...uint32) []byte {
		b := make([]byte, 4096)
		for i, w := range ws {
			binary.LittleEndian.PutUint32(b[4*i:], w)
		}
		return b
	}
	for _, c := range []struct {
		name string
		code []byte
		want bool
	}{
		// mov x9, sp; add x10, x0, #0xff0; mov sp, x10; str x30, [sp, #-16]!;
		// bl 1f; ldr x30, [sp], #16; mov sp, x9; ret; 1: mov x0, #42; ret
		{"switch", a64(0x910003e9, 0x913fc00a, 0x9100015f, 0xf81f0ffe, 0x94000004, 0xf84107fe, 0x9100013f, 0xd65f03c0, 0xd2800540, 0xd65f03c0), true},
		// stp x29, x30, [sp, #-32]!; mov x29, sp; sub sp, sp, #16; mov sp, x29; ldp x29, x30, [sp], #32; ret
		{"frame", a64(0xa9be7bfd, 0x910003fd, 0xd10043ff, 0x910003bf, 0xa8c27bfd, 0xd65f03c0), false},
	} {
		if _, _, got := A64AnonPlan(c.code, []int{0}); got != c.want {
			t.Errorf("arm64 %s: setsSP %v, want %v", c.name, got, c.want)
		}
	}
}
