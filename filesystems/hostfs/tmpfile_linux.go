package hostfs

import (
	"errors"
	"os"
	"path"
	"strconv"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/unix"
)

// hostTmpfile makes the file with the host's O_TMPFILE in dir. Its handle
// keeps the descriptor until the file's last open file is closed, so a link
// reaches the object through it while no name does.
func (f *HostDirFS) hostTmpfile(dn *HostNode, spec core.CreateSpec) (core.Node, core.File, error) {
	if dn.ref == nil {
		return nil, nil, errors.ErrUnsupported
	}
	d, err := dn.handle()
	if err != nil {
		return nil, nil, err
	}
	perm := uint32(core.HostMode(spec.Mode, false)) & 0o777
	fd, err := unix.Openat(d.fd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, perm)
	d.unref()
	switch err {
	case nil:
	case unix.EOPNOTSUPP, unix.EISDIR:
		return nil, nil, errors.ErrUnsupported
	default:
		return nil, nil, &os.PathError{Op: "open", Path: dn.p, Err: err}
	}
	fi := &HostInfo{}
	if err := fi.statx(fd, "", unix.AT_EMPTY_PATH); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	h := &hostHandle{hh: f.hh, fd: -1, id: fileID(fi), kind: core.Reg, idx: -1}
	h.gone.Store(true)
	h.mu.Lock()
	h.install(fd)
	h.mu.Unlock()
	n := f.handleNode(path.Join(dn.p, "#"+strconv.FormatUint(h.id.Ino, 10)), h)
	f.record(n.id, spec)
	f.tmps.add(n.id, &tmpObj{})
	nf, err := n.Open(os.O_RDWR)
	if err != nil {
		f.tmps.del(n.id)
		h.unref()
		return nil, nil, err
	}
	f.opens.keep(n.id, func() {
		f.tmps.del(n.id)
		h.unref()
	})
	return n, nf, nil
}
