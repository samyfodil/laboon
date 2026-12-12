package hostfs

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// cloneIn makes name in r a clonefile of from, with mode perm.
func cloneIn(r *os.Root, from, name string, perm os.FileMode) error {
	in, err := r.OpenFile(from, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	dir, err := r.OpenFile(filepath.Dir(name), unix.O_SEARCH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	base := filepath.Base(name)
	if err := unix.Fclonefileat(int(in.Fd()), int(dir.Fd()), base, unix.CLONE_NOFOLLOW|unix.CLONE_NOOWNERCOPY); err != nil {
		return cloneErr(err)
	}
	if err := unix.Fchmodat(int(dir.Fd()), base, uint32(perm), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		unix.Unlinkat(int(dir.Fd()), base, 0)
		return err
	}
	return nil
}
