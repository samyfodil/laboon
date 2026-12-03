package sandbox

import "testing"

// TestTmpfsLimits checks a tmpfs's size= and nr_inodes= as Linux's tmpfs
// keeps them: statfs reports them, a write that partly fits is short, one
// past the size and a create past the inodes fail ENOSPC, an unlinked file's
// room comes back once it is closed, and a remount resizes the mount but may
// neither shrink it below its use nor limit an unlimited one. Unlike Linux's
// tmpfs, which lets ftruncate make a sparse file past the size, a file takes
// its whole size here: the pages a shared mapping writes into a hole would
// go uncounted otherwise.
func TestTmpfsLimits(t *testing.T) {
	root, exe := guestRoot(t, "tmpfscap")
	code, out, errb := runGuest(t, root, exe)
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, out, errb)
	}
	want := `fresh: bsize 4096 blocks 16 bfree 16 bavail 16 files 8 ffree 7 tmpfs 1
write 100000: 65536
write past: No space left on device
full: bsize 4096 blocks 16 bfree 0 bavail 0 files 8 ffree 6 tmpfs 1
ftruncate 1M: No space left on device
fallocate 1M: No space left on device
unlinked, open: bsize 4096 blocks 16 bfree 0 bavail 0 files 8 ffree 6 tmpfs 1
closed: bsize 4096 blocks 16 bfree 16 bavail 16 files 8 ffree 7 tmpfs 1
files: 7, then No space left on device
mkdir: No space left on device
remount nr_inodes=4: Invalid argument
remount size=128k: ok
remounted: bsize 4096 blocks 32 bfree 32 bavail 32 files 8 ffree 7 tmpfs 1
write 100000: 100000
remount size=16k: Invalid argument
remount size=0: ok
remount size=1m: Invalid argument
unlimited: bsize 4096 blocks 0 bfree 0 bavail 0 files 8 ffree 6 tmpfs 1
mount size=12q: Invalid argument
mount size=50%: ok
half of RAM: yes
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}
