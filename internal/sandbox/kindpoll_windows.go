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
