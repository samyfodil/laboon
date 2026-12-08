package sandbox

// The Windows pipe and socket kinds' readiness, each with its own wait
// queues: a supervisor pipe's (bufferPipe), a host pipe end's (pipeEnd,
// woken by its watcher), a socket's (dsock, woken by dnet.changed).

func (pipeOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	if d.pipe != nil {
		switch p := d.pipe.io.(type) {
		case *bufferPipe:
			return p.poll(d.fx.oflags&lxOAccmod, w), pollQueue
		case *pipeEnd:
			return p.poll(w), pollQueue
		}
	}
	return pollDefaultMask, pollFixed
}

func (sockOps) poll(_ *dguest, d *dfile, w *waiter) (uint16, pollKind) {
	s := d.sk
	s.n.mu.Lock()
	defer s.n.mu.Unlock()
	queue(&s.wq, w)
	return s.pollMask(), pollQueue
}

// poll of a host stream: the run's stdio when it is a file or the null
// device, always ready, as Linux's regular files and /dev/null.
func (hostStreamOps) poll(*dguest, *dfile, *waiter) (uint16, pollKind) {
	return pollDefaultMask, pollFixed
}

// drainHost: Windows kinds wake their own queues.
func drainHost() {}

// fionread of a supervisor pipe: what its buffer holds, or what waits in the
// host pipe end it reads.
func (pipeOps) fionread(d *dfile) (int, error) {
	if d.pipe == nil || d.pipe.io == nil {
		return 0, lxErr(lxENOTTY)
	}
	switch p := d.pipe.io.(type) {
	case *bufferPipe:
		p.n.mu.Lock()
		defer p.n.mu.Unlock()
		return p.used, nil
	case *pipeEnd:
		return p.avail(), nil
	}
	return 0, lxErr(lxENOTTY)
}

// fionread of a host stream: what waits in a host pipe.
func (hostStreamOps) fionread(d *dfile) (int, error) {
	avail, ok := pipeAvail(d.f)
	if !ok {
		return 0, lxErr(lxENOTTY)
	}
	return int(avail), nil
}

// Linux's sockfs device number.
const sockfsDev = 0x8

// stat of a socket is its sockfs inode's.
func (sockOps) stat(g *dguest, d *dfile) (lxStat, lxErrno) {
	s := d.sk
	st := lxStat{dev: sockfsDev, ino: s.ino, mode: lxSIFSCK | 0o777, nlink: 1, uid: s.cred.uid, gid: s.cred.gid, blksize: 4096}
	d.attrs().over(&st)
	return st, 0
}
