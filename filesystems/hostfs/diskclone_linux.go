package hostfs

import (
	"os"

	"golang.org/x/sys/unix"
)

// cloneIn makes name in r a FICLONE of from, with mode perm.
func cloneIn(r *os.Root, from, name string, perm os.FileMode) error {
	in, err := r.OpenFile(from, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	err = unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
	if err == nil {
		err = out.Chmod(perm)
	}
	if err != nil {
		out.Close()
		r.Remove(name)
		return cloneErr(err)
	}
	return out.Close()
}
