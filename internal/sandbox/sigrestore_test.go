package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSigRestoreMask: a call under a temporary mask that fails with EINTR, no
// handler having run, has the real mask back before its last look for
// signals, so a signal that mask lets in, sent as the call goes back, is taken
// before the guest resumes. The hook has a sibling's sigwaitinfo take the
// SIGUSR2 that interrupted the call first, and sends the SIGUSR1 once the
// call's look under the temporary mask has found nothing. On macOS an arm64
// supervisor also runs the x86-64 build, and the arm64 one in the Rosetta host.
func TestSigRestoreMask(t *testing.T) {
	const usr1, usr2 = 1 << (10 - 1), 1 << (12 - 1)
	type run struct {
		name, guest string
		rosetta     bool
	}
	runs := []run{{"native", "sigrestore", false}}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		runs = append(runs, run{"x64", "sigrestore+x64", false}, run{"rosetta", "sigrestore", true})
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			if !r.rosetta {
				inHvf(t)
			}
			root, out := guestRoot(t, r.guest)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			arrived, took := make(chan struct{}), make(chan struct{})
			var arrive, take, send sync.Once
			sigTakeHook = func(g *dguest, allow uint64, wait bool, sig int) {
				switch {
				case wait && allow&usr2 != 0 && sig < 0:
					select {
					case <-arrived:
					case <-ctx.Done():
					}
				case wait && sig == 12:
					take.Do(func() { close(took) })
				case !wait && allow&usr1 == 0 && allow&usr2 != 0 && sig < 0:
					arrive.Do(func() { close(arrived) })
					select {
					case <-took:
					case <-ctx.Done():
					}
				case !wait && allow&usr1 == 0 && allow&usr2 != 0 && sig == 0:
					send.Do(func() {
						sr := g.sigs()
						sr.send(sr.proc(g.tgid), sr.thread(g.pid), 10, sigInfo{code: siTkill, a: uint64(g.tgid)}, nil)
					})
				}
			}
			defer func() { sigTakeHook = nil }()
			var o bytes.Buffer
			code, err := Run(ctx, out, Config{Args: []string{"sigrestore"}, Stdout: &o, Stderr: &o, RootFS: HostRoot(root)})
			if err != nil || code != 0 || !strings.Contains(o.String(), "sigrestore: ok") {
				t.Fatalf("code = %d, err = %v, out:\n%s", code, err, o.String())
			}
		})
	}
}
