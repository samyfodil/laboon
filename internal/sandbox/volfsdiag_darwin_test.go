package sandbox

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"golang.org/x/sys/unix"
)

// A temporary diagnostic for the CI host: which act first takes a device as
// one volfs does not serve, and what volfs gives for the volumes the suite
// works on.
func init() {
	hostfs.VolfsUnservedHook = func(dev, ino uint64) {
		fmt.Fprintf(os.Stderr, "volfsdiag: device %d taken as unserved at inode %d\n%s\n", dev, ino, debug.Stack())
	}
}

func TestVolfsDiag(t *testing.T) {
	wd, _ := os.Getwd()
	for _, dir := range []string{t.TempDir(), wd, os.Getenv("LC_GUEST_DIR"), "/tmp"} {
		if dir == "" {
			continue
		}
		var sf unix.Statfs_t
		if err := unix.Statfs(dir, &sf); err != nil {
			t.Logf("%s: statfs: %v", dir, err)
			continue
		}
		t.Logf("%s: fstype %s on %s from %s, fsid %#x", dir, unix.ByteSliceToString(sf.Fstypename[:]),
			unix.ByteSliceToString(sf.Mntonname[:]), unix.ByteSliceToString(sf.Mntfromname[:]), sf.Fsid.Val[0])
		d, err := os.MkdirTemp(dir, "vd")
		if err != nil {
			t.Logf("%s: mkdir: %v", dir, err)
			continue
		}
		defer os.RemoveAll(d)
		os.WriteFile(filepath.Join(d, "f"), nil, 0o644)
		os.Mkdir(filepath.Join(d, "sub"), 0o755)
		unix.Mkfifo(filepath.Join(d, "p"), 0o644)
		names := []string{".", "f", "sub", "p"}
		sock := filepath.Join(d, "s")
		if len(sock) < 100 {
			if l, err := net.Listen("unix", sock); err != nil {
				t.Logf("%s: listen: %v", sock, err)
			} else {
				defer l.Close()
				names = append(names, "s")
				if err := os.Rename(sock, filepath.Join(d, "s2")); err == nil {
					names = append(names, "s2")
				}
			}
		} else {
			t.Logf("%s: socket path too long to bind (%d)", sock, len(sock))
		}
		for _, n := range names {
			p := filepath.Join(d, n)
			var st unix.Stat_t
			if err := unix.Lstat(p, &st); err != nil {
				continue
			}
			vol := "/.vol/" + strconv.FormatUint(uint64(uint32(st.Dev)), 10) + "/" + strconv.FormatUint(st.Ino, 10)
			var vs unix.Stat_t
			verr := unix.Lstat(vol, &vs)
			res := fmt.Sprintf("ok, same=%v", verr == nil && vs.Ino == st.Ino && vs.Dev == st.Dev)
			if verr != nil {
				res = verr.Error()
			}
			if st.Mode&unix.S_IFMT == unix.S_IFSOCK {
				if c, err := net.Dial("unix", vol); err != nil {
					res += fmt.Sprintf("; connect: %v", err)
				} else {
					c.Close()
					res += "; connect ok"
				}
			}
			t.Logf("%s: dev %d ino %d mode %#o: %s -> %s", n, st.Dev, st.Ino, st.Mode, vol, res)
		}
	}
}
