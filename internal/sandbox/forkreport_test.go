package sandbox

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestForkReportAfterExec: a parent's fork report that comes once the child
// has exec'd does not give the child back the stub its exec ended, whose end
// would then end the exec'd program (aslr's first child execs itself to
// report where it was placed). The report is held until the child's exec has
// ended its old stub, and the exec until the report is taken. Darwin's fork
// and exec take these paths; elsewhere the hooks are not reached and the run
// is aslr's own.
func TestForkReportAfterExec(t *testing.T) {
	root, prog := guestRoot(t, "aslr")
	var target atomic.Int64
	execGone, reported := make(chan struct{}), make(chan struct{})
	var stale atomic.Int64
	var fs atomic.Pointer[dfs]
	var once sync.Once
	forkReportHook = func(gpid int, done bool) {
		if !done {
			if target.CompareAndSwap(0, int64(gpid)) {
				<-execGone
			}
			return
		}
		if int64(gpid) != target.Load() {
			return
		}
		f := fs.Load()
		f.mu.Lock()
		if p := f.procs[gpid]; p != nil {
			stale.Store(int64(p.ospid))
		}
		f.mu.Unlock()
		close(reported)
	}
	execStubGoneHook = func(g *dguest) {
		if int64(g.pid) != target.Load() {
			return
		}
		once.Do(func() {
			fs.Store(g.dfs)
			close(execGone)
			<-reported
		})
	}
	defer func() { forkReportHook, execStubGoneHook = nil, nil }()
	var o bytes.Buffer
	code, err := Run(context.Background(), prog, Config{Args: []string{"aslr"}, Stdout: &o, Stderr: &o, RootFS: HostRoot(root)})
	if s := stale.Load(); s != 0 {
		t.Errorf("the late fork report named stub %d, which the child's exec ended", s)
	}
	if err != nil || code != 0 || !strings.Contains(o.String(), "aslr fails=0") {
		t.Fatalf("code = %d, err = %v, out:\n%s", code, err, o.String())
	}
}
