//go:build darwin || linux

package sandbox

import "golang.org/x/sys/unix"

// The host-backed kinds' readiness: each registers its own host descriptors
// with the host poller (hostwatch_unix.go), whose events wake its wait
// queue, and reads the level from the host.

// poll of a pipe end is its supervisor pipe's (pipe_darwin.go), or its host
// pipe's.
func (pipeOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	if m, ok := ringPoll(d, w); ok {
		return m, pollQueue
	}
	return hostFilePoll(d, w, func(fd int) ([]hostSrc, hostLevelHint, bool) {
		return []hostSrc{{fd: fd}}, levelPipe | accessHint(fd), true
	})
}

// poll of a host stream is its descriptor's; a regular file or directory is
// always ready, as Linux's.
func (hostStreamOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	return hostFilePoll(d, w, func(fd int) ([]hostSrc, hostLevelHint, bool) {
		var st unix.Stat_t
		var h hostLevelHint
		if unix.Fstat(fd, &st) == nil {
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFREG, unix.S_IFDIR:
				return nil, 0, false
			case unix.S_IFIFO:
				h = levelPipe
			}
		}
		return []hostSrc{{fd: fd}}, h | accessHint(fd), true
	})
}

// poll of a socket is its host socket's, with its side of the run's own
// loopback when it has one (sockLevel).
func (sockOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	if d.f == nil {
		return pollDefaultMask, pollFixed
	}
	hw, ok := d.hostQueue(func() ([]hostSrc, hostLevelHint) { return sockSrcs(d), 0 })
	if !ok {
		return pollDefaultMask, pollFixed
	}
	queue(&hw.q, w)
	if _, ok := d.sk.heldLen(); ok {
		return sockLevel(d) | lxPollIn | lxPollRdnorm, pollQueue
	}
	return sockLevel(d), pollQueue
}

func sockSrcs(d *dfile) []hostSrc {
	s := []hostSrc{{fd: hostFd(d.f), stream: d.sk.typ == lxSockStream}}
	if d.sk.vlo != nil {
		s = append(s, hostSrc{fd: hostFd(d.sk.vlo)})
	}
	return s
}

// hostFilePoll is the readiness of a kind with one host descriptor, which
// srcs names on first use; with none to watch the file is always ready.
func hostFilePoll(d *dfile, w *waiter, srcs func(fd int) ([]hostSrc, hostLevelHint, bool)) (uint16, pollKind) {
	if d.f == nil {
		return pollDefaultMask, pollFixed
	}
	fd := hostFd(d.f)
	hw, ok := d.hostQueue(func() ([]hostSrc, hostLevelHint) {
		s, h, ok := srcs(fd)
		if !ok {
			return nil, 0
		}
		return s, h
	})
	if !ok {
		return pollDefaultMask, pollFixed
	}
	queue(&hw.q, w)
	return hostLevel(fd, hw.hint), pollQueue
}

// accessHint is host descriptor fd's access mode as a hostLevelHint.
func accessHint(fd int) hostLevelHint {
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	switch {
	case err != nil:
		return 0
	case fl&unix.O_ACCMODE == unix.O_WRONLY:
		return levelWronly
	case fl&unix.O_ACCMODE == unix.O_RDONLY:
		return levelRdonly
	}
	return 0
}

// pipeStat is fstat of a pipe end with no node: its host pipe's, owned by the
// pipe's creator.
func (g *dguest) pipeStat(d *dfile) (lxStat, lxErrno) {
	if d.f == nil {
		return lxStat{}, lxEBADF
	}
	fi, err := g.fileInfo(d)
	if err != nil {
		return lxStat{}, osErrno(err)
	}
	st := g.linuxStat(fi)
	if p := d.pipe; p != nil {
		st.uid, st.gid = p.uid, p.gid
	}
	d.attrs().over(&st)
	return st, 0
}
