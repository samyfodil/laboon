package sandbox

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// TestKillCred checks the signal and process_vm credential gates: a same-uid
// signal is allowed, but a process that dropped to a different uid can neither
// signal nor read the memory of the (root) process it no longer owns. The guest
// runs as root (Config.User nil), so the child can setuid away.
func TestKillCred(t *testing.T) {
	root, exe := guestRoot(t, "killcred")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := Run(ctx, exe, Config{Args: []string{exe}, RootFS: HostRoot(root), Stdout: &out, Stderr: &out})
	s := out.String()
	if err != nil || code != 0 || !strings.Contains(s, "KILLCRED-DONE") {
		t.Fatalf("probe code=%d err=%v out=%q", code, err, s)
	}
	t.Logf("killcred output:\n%s", s)
	const eperm = "Operation not permitted"
	if !strings.Contains(s, "same-uid-kill rc=0") {
		t.Errorf("same-uid kill should be allowed: %q", s)
	}
	if !strings.Contains(s, "xuid-kill rc=-1 errno="+eperm) {
		t.Errorf("cross-uid kill should be EPERM: %q", s)
	}
	if !strings.Contains(s, "xuid-procvm rc=-1 errno="+eperm) {
		t.Errorf("cross-uid process_vm should be EPERM: %q", s)
	}
}

// TestThreadCreds checks credentials are per thread: a raw set*id or capset
// changes the calling thread alone, permission checks judge by the acting
// thread, a fork or exec from a thread carries its ids, and libc's setuid
// reaches every thread (glibc's SIGSETXID, musl's __synccall).
func TestThreadCreds(t *testing.T) {
	for _, g := range []string{"tcreds", "tcreds+musl"} {
		t.Run(g, func(t *testing.T) { runC(t, g, "ALL OK") })
	}
}

// TestTaskState checks what Linux keeps per task rather than per process:
// the parent-death signal (fired by the exit of the thread that forked the
// child), nice and the I/O priority (named by tid, judged by the target
// thread's ids); a kill naming a tid judged by that thread; si_uid and si_pid
// of kill, tgkill and SIGCHLD; and priority and limit pids taken in the
// caller's pid namespace.
func TestTaskState(t *testing.T) {
	for _, g := range []string{"credgaps", "credgaps+musl"} {
		t.Run(g, func(t *testing.T) { runC(t, g, "ALL OK") })
	}
}

// TestSchedIO checks the sched_* calls' permissions (the target's owner,
// RLIMIT_RTPRIO, RLIMIT_NICE, SCHED_IDLE, SCHED_RESET_ON_FORK, CAP_SYS_NICE)
// and sched_setattr/sched_getattr; CLONE_IO's shared I/O priority; the sizes
// /proc's links report; and a connect to an AF_UNIX listener whose backlog is
// full, which waits for room or fails EAGAIN.
func TestSchedIO(t *testing.T) {
	for _, g := range []string{"schedio", "schedio+musl"} {
		t.Run(g, func(t *testing.T) { runC(t, g, "ALL OK") })
	}
}
