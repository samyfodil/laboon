package sandbox

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// Fuzz targets for the supervisor's decoders of guest bytes: a guest's own
// seccomp filter and sendmsg control messages (the ELF loader's is in
// load_linux_test.go). A panic in a handler fails the whole run.

// seccompPacket lays seccomp_data out as x/net/bpf's big-endian loads read it,
// so a 32-bit absolute load sees the same word the kernel's native load does.
func seccompPacket(d *seccompData) []byte {
	var p [seccompDataLen]byte
	be := binary.BigEndian
	for off := uint32(0); off < seccompDataLen; off += 4 {
		v, _ := d.word(off)
		be.PutUint32(p[off:], v)
	}
	return p[:]
}

// A guest's seccomp filter that laboon accepts must give the verdict classic
// BPF gives (x/net/bpf as the oracle, which divides by zero as the kernel's
// cBPF conversion does: the filter returns 0).
func FuzzSeccompBPF(f *testing.F) {
	allowAll := []byte{0x06, 0, 0, 0, 0, 0, 0xff, 0x7f}
	f.Add(allowAll, uint32(1), uint64(2), uint64(3))
	ldDiv := []byte{
		0x20, 0, 0, 0, 0x10, 0, 0, 0, // ld [16] (args[0] lo)
		0x01, 0, 0, 0, 0, 0, 0, 0, // ldx #0
		0x3c, 0, 0, 0, 0, 0, 0, 0, // div x
		0x06, 0, 0, 0, 0, 0, 0xff, 0x7f, // ret ALLOW
	}
	f.Add(ldDiv, uint32(1), uint64(2), uint64(3))
	f.Fuzz(func(t *testing.T, prog []byte, nr uint32, a0, ip uint64) {
		if len(prog) > 8*64 || !bpfValidate(prog) {
			return
		}
		raw := make([]bpf.Instruction, len(prog)/8)
		for i := range raw {
			o := 8 * i
			switch rd16(prog[o:]) {
			case 0x81, 0x21:
				return // x/net/bpf disassembles LDX|W|LEN and LDX|W|ABS as loads into A, not X
			case 0x6c, 0x7c:
				return // x/net/bpf shifts by X as Go does; the kernel masks X by 31
			}
			raw[i] = bpf.RawInstruction{Op: rd16(prog[o:]), Jt: prog[o+2], Jf: prog[o+3], K: le32(prog[o+4:])}.Disassemble()
		}
		vm, err := bpf.NewVM(raw)
		if err != nil {
			return // outside what the oracle models (e.g. no final return)
		}
		d := seccompData{nr: nr, arch: 0xc000003e, ip: ip, args: [6]uint64{a0, a0 >> 3, 7, 0, ^a0, 1}}
		want, err := vm.Run(seccompPacket(&d))
		if err != nil {
			return
		}
		if got := bpfRun(prog, &d); got != uint32(want) {
			t.Fatalf("filter % x on nr=%d a0=%#x: laboon=%#x classic BPF=%#x", prog, nr, a0, got, uint32(want))
		}
	})
}

// Control messages from sendmsg (msg_control, up to 64 KiB, guest bytes).
func FuzzCmsg(f *testing.F) {
	cred := make([]byte, 32)
	binary.LittleEndian.PutUint64(cred, 28)
	binary.LittleEndian.PutUint32(cred[8:], lxSolSocket)
	binary.LittleEndian.PutUint32(cred[12:], lxScmCredentials)
	f.Add(cred)
	f.Fuzz(func(t *testing.T, ctl []byte) {
		if len(ctl) > 1<<16 {
			return
		}
		parseGuestCred(ctl)
		g := &dguest{ft: newFtable()}
		g.hostControl(ctl, 1)
	})
}
