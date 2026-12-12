//go:build darwin || linux

package sandbox

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestArgOuts: a call's results reach guest memory as Linux writes them, past
// the number that can wait in the stub, with EFAULT for one that faults
// there, and with a tracer attaching mid-call; and a position-dependent
// program (HVF on macOS) exec'd into finds none of the exec's inputs or
// results left over (testdata/argouts.c, argexec_nopie.c).
func TestArgOuts(t *testing.T) {
	root, exe := guestRoot(t, "argouts")
	copyGuest(t, filepath.Join(root, "argexec_nopie+musl"), "argexec_nopie+musl")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"argouts"}, "argouts fails=0"},
		{[]string{"argouts", "exec", "/argexec_nopie+musl"}, "argexec fails=0"},
	} {
		if len(c.args) > 1 {
			needLowGuest(t)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		var out bytes.Buffer
		code, err := Run(ctx, exe, Config{Args: c.args, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
		cancel()
		if err != nil || code != 0 || !strings.Contains(out.String(), c.want) {
			t.Fatalf("%v: code=%d err=%v out:\n%s", c.args[1:], code, err, out.String())
		}
	}
}

// TestArgValidate runs fs and net guests with every syscall input the stub
// copied checked against guest memory as a handler takes it.
func TestArgValidate(t *testing.T) {
	argValidate = true
	defer func() { argValidate = false }()
	t.Run("argouts", TestArgOuts)
	for _, name := range []string{"argfault", "epollet", "epollclose", "pollerr", "seqsock", "fiforeuse", "nldump", "writevatomic", "fsmagic", "tmpfsgaps"} {
		t.Run(name, func(t *testing.T) {
			root, exe := guestRoot(t, name)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			var out bytes.Buffer
			code, err := Run(ctx, exe, Config{Args: []string{name}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
			if err != nil || code != 0 {
				t.Fatalf("code=%d err=%v out:\n%s", code, err, out.String())
			}
		})
	}
}
