package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// saveTerminal records the modes and code pages of the console laboon was
// started on and returns what puts back any that changed.
func saveTerminal() func() {
	type saved struct {
		h    windows.Handle
		mode uint32
	}
	var ms []saved
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		h := windows.Handle(f.Fd())
		var m uint32
		if windows.GetConsoleMode(h, &m) == nil {
			ms = append(ms, saved{h, m})
		}
	}
	if len(ms) == 0 {
		return func() {}
	}
	in, inErr := windows.GetConsoleCP()
	out, outErr := windows.GetConsoleOutputCP()
	return func() {
		for _, s := range ms {
			var m uint32
			if windows.GetConsoleMode(s.h, &m) == nil && m != s.mode {
				windows.SetConsoleMode(s.h, s.mode)
			}
		}
		if inErr == nil {
			windows.SetConsoleCP(in)
		}
		if outErr == nil {
			windows.SetConsoleOutputCP(out)
		}
	}
}
