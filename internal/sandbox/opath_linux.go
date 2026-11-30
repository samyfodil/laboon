package sandbox

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

type devIno struct{ dev, ino uint64 }

func osFstatIno(f *os.File) (devIno, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return devIno{}, err
	}
	return devIno{st.Dev, st.Ino}, nil
}

// reopenMode re-opens the host handle p through the supervisor's own
// /proc/self/fd entry with the host access mode in hf, checking the identity so
// a racing replacement cannot redirect it.
func reopenMode(p *os.File, hf int) (*os.File, lxErrno) {
	a, err := osFstatIno(p)
	if err != nil {
		return nil, lxEACCES
	}
	f, err := os.OpenFile(procFdPath(int(p.Fd())), hf&^(os.O_CREATE|os.O_EXCL|os.O_TRUNC), 0)
	if err != nil {
		return nil, osErrno(err)
	}
	b, err := osFstatIno(f)
	if err != nil || a != b {
		f.Close()
		return nil, lxEACCES
	}
	return f, 0
}

// procFdPath is the /proc magic link that names fd of this process.
func procFdPath(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }
