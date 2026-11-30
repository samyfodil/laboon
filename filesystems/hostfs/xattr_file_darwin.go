//go:build darwin

package hostfs

import "golang.org/x/sys/unix"

func (h hostFile) Getxattr(name string) ([]byte, error) {
	val := make([]byte, xattrSizeMax)
	n, err := unix.Fgetxattr(int(fdOf(h.File)), name, val)
	if err != nil {
		return nil, err
	}
	return val[:n:n], nil
}

func (h hostFile) Listxattr() ([]byte, error) {
	raw := make([]byte, 1<<16)
	n, err := unix.Flistxattr(int(fdOf(h.File)), raw)
	if err != nil {
		return nil, err
	}
	return raw[:n:n], nil
}

func (h hostFile) Setxattr(name string, value []byte, flags int) error {
	return fsetxattr(int(fdOf(h.File)), name, value, flags)
}

func (h hostFile) Removexattr(name string) error {
	return unix.Fremovexattr(int(fdOf(h.File)), name)
}
