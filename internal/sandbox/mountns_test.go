package sandbox

import (
	"strings"
	"sync"
	"testing"

	"github.com/samyfodil/laboon/internal/namespace"
)

// A network namespace file joins only what its opener or binder could join:
// a guest that left the host network cannot get back to it by binding or
// opening the namespace file of a process still there, while a bind made from
// the host network, or of another process's namespace, holds that namespace
// for whoever opens it.
func TestNsBindJoinPolicy(t *testing.T) {
	needLowGuest(t)
	code, out := runBusybox(t, `mkdir /t && touch /t/a /t/host /t/c && mkfifo /t/p /t/q && `+
		`readlink /proc/self/ns/net && mount --bind /proc/self/ns/net /t/host && `+
		`unshare -n sh -c 'readlink /proc/self/ns/net; `+
		`mount --bind /proc/1/ns/net /t/a 2>/dev/null || echo bind-refused; `+
		`nsenter --net=/proc/1/ns/net true 2>/dev/null || echo join-refused; `+
		`nsenter --net=/t/host readlink /proc/self/ns/net' && `+
		`{ unshare -n sh -c 'readlink /proc/self/ns/net > /t/p; exec cat /t/q' & } && read n < /t/p && echo $n && `+
		`mount --bind /proc/$!/ns/net /t/c && nsenter --net=/t/c readlink /proc/self/ns/net && echo > /t/q && wait`)
	l := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(l) != 7 || l[1] == l[0] || l[2] != "bind-refused" || l[3] != "join-refused" || l[4] != l[0] ||
		l[5] == l[0] || l[5] == l[1] || l[6] != l[5] {
		t.Fatalf("code = %d, out = %q", code, out)
	}
}

// A bind of a network namespace file pins only a namespace still live: when
// the namespace the source walk found ends before the bind holds it (its
// only process moves to another), the bind fails rather than pinning an id
// that names nothing.
func TestNsBindWalkedNetnsEnds(t *testing.T) {
	needLowGuest(t)
	var once sync.Once
	hit := false
	walkedHook = func(g *dguest, op string, loc namespace.Loc) {
		n := nsLink(loc)
		if op != "bind" || n == nil || !isNetLink(n) || n.netns == 0 {
			return
		}
		once.Do(func() {
			hit = true
			fs := g.dfs
			fs.mu.Lock()
			var in []*dguest
			for _, p := range fs.procs {
				if p.g != nil && !p.g.nsGone && p.g.netns() == n.netns {
					in = append(in, p.g)
				}
			}
			id := fs.newNetns(nil)
			fs.mu.Unlock()
			for _, t := range in {
				t.setNetns(id)
			}
		})
	}
	t.Cleanup(func() { walkedHook = nil })
	code, out := runBusybox(t, `mkdir /t && touch /t/c && mkfifo /t/p /t/q && `+
		`{ unshare -n sh -c 'echo > /t/p; exec cat /t/q' & } && cat /t/p >/dev/null && `+
		`{ mount --bind /proc/$!/ns/net /t/c 2>/dev/null || echo gone; } && stat -f -c %t /t/c && echo > /t/q && wait`)
	if code != 0 || !hit || !strings.HasPrefix(out, "gone\n") || strings.Contains(out, "6e736673") {
		t.Fatalf("code = %d, hit = %v, out = %q", code, hit, out)
	}
}

// A CLONE_NEWNS child starts with a copy of its parent namespace's mounts,
// a namespace bind among them, as on Linux: the copy is the child's own, so
// its umount leaves the parent's mount, and it outlives the parent namespace.
func TestMountNsInherits(t *testing.T) {
	needLowGuest(t)
	code, out := runBusybox(t, `mkdir /m && touch /x && mkfifo /q /r /s && `+
		`unshare -mn sh -c 'readlink /proc/self/ns/net; mount -t tmpfs none /m && touch /m/f && mount --bind /proc/self/ns/net /x && `+
		`unshare -mn sh -c "ls /m; stat -f -c %t /x; nsenter --net=/x readlink /proc/self/ns/net; umount /m; ls /m; echo --" && `+
		`ls /m && stat -f -c %t /x && { unshare -m sh -c "echo > /s; cat /q >/dev/null; ls /m > /r" & } && cat /s >/dev/null' && `+
		`echo > /q && read l < /r && echo $l && echo -- && ls /m && stat -f -c %t /x`)
	l := strings.Split(strings.TrimSpace(out), "\n")
	want := []string{"", "f", "6e736673", "", "--", "f", "6e736673", "f", "--", ""}
	if code != 0 || len(l) != len(want) || l[3] != l[0] || l[9] == "6e736673" {
		t.Fatalf("code = %d, out = %q", code, out)
	}
	for i, w := range want {
		if w != "" && l[i] != w {
			t.Fatalf("line %d = %q, want %q; out = %q", i, l[i], w, out)
		}
	}
}

// A mount namespace its last process leaves by unshare is freed then, not at
// the end of the run: a process unsharing in a loop keeps one copy of its
// mounts, not one per unshare.
func TestMountNsLeftByUnshare(t *testing.T) {
	needLowGuest(t)
	mounts, seen := -1, 0
	walkedHook = func(g *dguest, op string, loc namespace.Loc) {
		if op != "mount" {
			return
		}
		if seen++; seen != 2 {
			return
		}
		fs := g.dfs
		fs.dynMu.Lock()
		mounts = 0
		for _, m := range fs.dynMounts {
			if !m.base {
				mounts++
			}
		}
		fs.dynMu.Unlock()
	}
	t.Cleanup(func() { walkedHook = nil })
	code, out := runBusybox(t, `mkdir /m /n && unshare -m sh -c 'mount -t tmpfs none /m && `+
		`exec unshare -m unshare -m unshare -m unshare -m mount -t tmpfs none /n'`)
	if code != 0 || mounts != 1 {
		t.Fatalf("code = %d, mounts = %d, out = %q", code, mounts, out)
	}
}

// A mount goes on a directory only if it is one, and on a non-directory
// only if it is not one, as Linux's graft_tree has it.
func TestMountKindMismatch(t *testing.T) {
	needLowGuest(t)
	code, out := runBusybox(t, `mkdir /d && touch /f && `+
		`{ mount --bind /proc/self/ns/net /d 2>&1 || echo e1; } && { mount --bind /tmp /f 2>&1 || echo e2; } && `+
		`{ mount -t tmpfs none /f 2>&1 || echo e3; } && stat -f -c %t /d && ls -ld /d | cut -c1`)
	if code != 0 || strings.Count(out, "Not a directory") != 3 || !strings.Contains(out, "e1\n") ||
		!strings.Contains(out, "e2\n") || !strings.Contains(out, "e3\n") || !strings.HasSuffix(out, "\nd\n") || strings.Contains(out, "6e736673") {
		t.Fatalf("code = %d, out = %q", code, out)
	}
}
