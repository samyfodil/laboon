package sandbox

import (
	"bytes"
	"context"
	"testing"
)

// TestMaxTasks checks that Config.MaxTasks is the root cgroup's pids.max: the
// run's threads and its unreaped processes count together, a fork past it
// fails with EAGAIN and is counted in pids.events, the guest cannot raise it,
// and a reaped process gives its place back. Adapted from PR #28.
func TestMaxTasks(t *testing.T) {
	root, exe := guestRoot(t, "taskcap")
	var out bytes.Buffer
	code, err := Run(context.Background(), exe, Config{RootFS: HostRoot(root), Args: []string{exe}, Stdout: &out, Stderr: &out, MaxTasks: 8})
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
	// The main thread, 3 threads and 4 unreaped children are 8 tasks.
	want := `threads 3 zombies 4 errno Resource temporarily unavailable
pids.max: 8
pids.current: 8
pids.events: max 1
raise pids.max: Operation not permitted
pids.current: 4
after reaping: fork ok
chains of 4 forks: ok
thread bomb: 4 more, then Resource temporarily unavailable
`
	if out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

// TestCgroupPids checks the pids controller of the cgroup hierarchy: a
// process moves through cgroup.procs and /proc/<pid>/cgroup follows it,
// pids.current counts each subtree's tasks, zombies included, a pids.max
// refuses a fork below it with EAGAIN and counts it in pids.events up the
// tree, a populated cgroup cannot be removed, a cgroup namespace roots both
// /proc/<pid>/cgroup and a cgroup2 mount at its cgroup, and clone3 with
// CLONE_INTO_CGROUP starts the child in the cgroup it names.
func TestCgroupPids(t *testing.T) {
	root, exe := guestRoot(t, "cgpids")
	code, out, errb := runGuest(t, root, exe)
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, out, errb)
	}
	want := `self: 0::/
mkdir a: ok
mkdir a/b: ok
a pids.max: max
set a pids.max 4: ok
set a/b pids.max 10: ok
set a pids.max junk: Invalid argument
move to a/b: ok
move a pid that is not there: No such process
self: 0::/a/b
a/b procs is me: yes
root procs: []
a populated: populated 1 frozen 0
current root 1 a 1 a/b 1
forks in a/b under a's 4: 3, then Resource temporarily unavailable
current root 4 a 4 a/b 4
events root [max 1] a [max 1] a/b [max 0]
move a child to the root: ok
current a 3
reaped but one: current a 1
zombie counts: a/b 2
reaped: a/b 1
rmdir busy a/b: Device or resource busy
in its namespace: 0::/
its cgroup from the root: 0::/a/b
move back: ok
the moved parent from it: 0::/../..
mount: ok
its mount's pids.max: 10
mkdir in its mount: ok, seen at a/b/c
a populated: populated 0 frozen 0
as uid 1000: join a/b Permission denied, a pids.max Permission denied, mkdir Permission denied
a pids.max: 4
cloned into: 0::/a/b
rmdir a/b: ok
rmdir a: ok
self: 0::/
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// TestCgroupDelegation checks cgroup v2 delegation: chown of a cgroup's
// directory and files keeps the owner stat shows, a uid-1000 delegatee creates
// cgroups it owns below its delegated cgroup and moves itself between them,
// but cannot write the delegated cgroup's resource files, move out through a
// common ancestor it cannot write, or chown what it does not own; a cgroup
// namespace's root keeps its resource files from the processes inside; a
// write is checked with the credentials its file was opened with.
func TestCgroupDelegation(t *testing.T) {
	root, exe := guestRoot(t, "cgdeleg")
	code, out, errb := runGuest(t, root, exe)
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, out, errb)
	}
	want := `mkdir d: ok, e: ok
d: 0:0 755
chown d: ok, procs: ok, threads: ok
chown e: ok, procs: ok
d: 1000:1000 755, procs 1000:1000 644, threads 1000:1000 644, pids.max 0:0 644, subtree_control 0:0 644
join d: ok
as 1000: mkdir d/w1 ok, d/w2 ok
d/w1: 1000:1000 755, d/w2: 1000:1000 700, d/w1/pids.max: 1000:1000 644
join d/w1: ok, 0::/d/w1
join d/w2: ok, 0::/d/w2
d/w1 pids.max: ok
d pids.max: Permission denied, d subtree_control: Permission denied
join e: Permission denied, the root: Permission denied, 0::/d/w2
chown d/pids.max: Operation not permitted, d/w1 to 2000: Operation not permitted, d/cgroup.procs to root: Operation not permitted, d/w1 group 1000: ok
mkdir at the root: Permission denied, rmdir d/w1: ok
d/w2: 1000:1000 700
join d/w2: ok, unshare: ok, 0::/
root of its namespace: pids.max Operation not permitted, cgroup.max.depth Operation not permitted, cgroup.subtree_control ok, cgroup.procs ok
mkdir d/w2/y: ok, its pids.max ok
opened as 1000, written as root: Permission denied, 0::/
as root: d pids.max ok, rmdir d/w2 ok, d ok, e ok
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}
