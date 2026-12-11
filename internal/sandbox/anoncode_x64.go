//go:build windows || darwin

package sandbox

import "github.com/samyfodil/laboon/internal/rewrite"

// x64AnonAnalyze finds the syscall sites of a page of x86-64 code made at run
// time (anoncode.go) and the targets of its branches out of it, with each
// site's run a trampoline can take, and whether it moves the stack somewhere
// new.
func x64AnonAnalyze(code []byte, entries []int) (sites []int, steal []uint8, exits []int, setsSP bool) {
	plan, exits, setsSP := rewrite.AnonPlan(code, entries)
	for _, s := range plan {
		off, st := int(s.Off), s.Steal
		if n := rewrite.InsnLen(code[off:]); n > 2 {
			// A prefixed syscall: its 0f 05 is the site, and the stub,
			// finding the trap past the prefixes it keeps, serves it there.
			off, st = off+n-2, 0
		}
		sites = append(sites, off)
		steal = append(steal, st)
	}
	return sites, steal, exits, setsSP
}

// x64UntrapSite turns the stub's trap (ud2) at off in code back into the
// syscall it replaced.
func x64UntrapSite(code []byte, off int) {
	if off+2 <= len(code) && code[off] == 0x0f && code[off+1] == 0x0b {
		code[off+1] = 0x05
	}
}
