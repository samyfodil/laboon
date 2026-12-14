//go:build windows || darwin

package sandbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// anonMem is guest memory in 4 KiB pages, int3 where nothing was put.
type anonMem map[uint64][]byte

func (m anonMem) put(addr uint64, b ...byte) {
	p := m[addr&^4095]
	if p == nil {
		p = bytes.Repeat([]byte{0xcc}, 4096)
		m[addr&^4095] = p
	}
	copy(p[addr&4095:], b)
}

// jmp puts a jmp rel32 to to at addr.
func (m anonMem) jmp(addr, to uint64) {
	b := []byte{0xe9, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[1:], uint32(int32(int64(to)-int64(addr+5))))
	m.put(addr, b...)
}

func (m anonMem) read(addr uint64, b []byte) error {
	p := m[addr&^4095]
	if p == nil || addr&4095+uint64(len(b)) > 4096 {
		return errors.New("unmapped")
	}
	copy(b, p[addr&4095:])
	return nil
}

// A page that ran and gains an entry runs on when its analysis with the
// entry places what it holds already, and is rewritten again when the entry
// shows a syscall there; an entry that analysis gives the page being
// rewritten counts in that page's own sites.
func TestAnonAgain(t *testing.T) {
	const ps, x, y = 4096, 0x10000, 0x11000
	run := func(t *testing.T, m anonMem) (*anonCode, []uint64) {
		a := &anonCode{x64: true}
		if _, ok := a.analyze(ps, y, y, m.read, nil); !ok {
			t.Fatal("analyze y")
		}
		if len(a.pages[y].patched) != 0 {
			t.Fatalf("y ran with sites %v", a.pages[y].patched)
		}
		gained, ok := a.analyze(ps, x, x, m.read, nil)
		if !ok {
			t.Fatal("analyze x")
		}
		if !slices.Contains(gained, y) {
			t.Fatalf("y gained no entry: %#x", gained)
		}
		return a, a.again(ps, x, gained, m.read)
	}
	t.Run("no syscall", func(t *testing.T) {
		m := anonMem{}
		m.put(y, 0xc3)
		m.put(y+0x100, 0xc3)
		m.jmp(x, y+0x100)
		if _, again := run(t, m); len(again) != 0 {
			t.Fatalf("again %#x", again)
		}
	})
	t.Run("syscall shown", func(t *testing.T) {
		m := anonMem{}
		m.put(y, 0xb8, 0x90, 0x0f, 0x05, 0x90, 0xc3) // mov eax, imm32 holding a syscall's bytes; ret
		m.jmp(x, y+2)
		a, again := run(t, m)
		if !slices.Equal(again, []uint64{y}) {
			t.Fatalf("again %#x", again)
		}
		if len(a.pages[y].patched) != 0 {
			t.Fatalf("y recorded as rewritten before it is: %v", a.pages[y].patched)
		}
	})
	t.Run("entries it runs with stand", func(t *testing.T) {
		const z = 0x12000
		m := anonMem{}
		m.jmp(z, y+0x80)
		m.put(y, 0xc3)
		m.put(y+0x80, 0xc3)
		m.put(y+0x100, 0xc3)
		m.jmp(x, y+0x100)
		a := &anonCode{x64: true}
		for _, p := range []uint64{z, y} {
			if _, ok := a.analyze(ps, p, p, m.read, nil); !ok {
				t.Fatalf("analyze %#x", p)
			}
		}
		m.put(z, 0xc3)
		gained, ok := a.analyze(ps, x, x, m.read, nil)
		if !ok {
			t.Fatal("analyze x")
		}
		if again := a.again(ps, x, gained, m.read); len(again) != 0 {
			t.Fatalf("again %#x", again)
		}
		if !slices.ContainsFunc(a.pages[y].entries, func(e anonEntry) bool { return e.from == z }) {
			t.Fatalf("y dropped the entry it runs with: %+v", a.pages[y].entries)
		}
	})
	t.Run("back to the page rewritten", func(t *testing.T) {
		m := anonMem{}
		m.put(y, 0xc3)
		m.jmp(y+0x100, x+3)
		m.put(x, 0xb8, 0x90, 0x90, 0x0f, 0x05) // mov eax, imm32 holding a syscall's bytes
		m.jmp(x+5, y+0x100)
		a, again := run(t, m)
		if len(again) != 0 {
			t.Fatalf("again %#x", again)
		}
		if !slices.Equal(a.pages[x].patched, []int{3}) {
			t.Fatalf("x sites %v, want [3]", a.pages[x].patched)
		}
	})
}
