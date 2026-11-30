//go:build linux || darwin

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A caller's file opened to append stays the guest's to change: F_SETFL takes
// O_APPEND off the shared description, and pwrite then writes where it says.
// /dev/stdout opens a description of its own, without the caller's O_APPEND.
func TestStdioAppendFile(t *testing.T) {
	exe := guestPath(t, "stdiofile")
	for _, c := range []struct {
		mode, want string
		appends    bool
	}{
		{"unappend", "qZe\n", false},
		{"reopenappend", "qZe\n!", true},
	} {
		t.Run(c.mode, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(name, []byte("pre\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			code, err := Run(context.Background(), exe, Config{Args: []string{"stdiofile", c.mode}, Stdout: f})
			if err != nil || code != 0 {
				t.Fatalf("code %d err %v", code, err)
			}
			if b, err := os.ReadFile(name); err != nil || string(b) != c.want {
				t.Fatalf("content %q, want %q (%v)", b, c.want, err)
			}
			fl, err := unix.FcntlInt(uintptr(hostFd(f)), unix.F_GETFL, 0)
			if err != nil || (fl&unix.O_APPEND != 0) != c.appends {
				t.Fatalf("caller's flags %#x, O_APPEND want %v (%v)", fl, c.appends, err)
			}
		})
	}
}
