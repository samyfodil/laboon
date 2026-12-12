//go:build darwin

package sandbox

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/samyfodil/laboon/internal/namespace"
	"golang.org/x/sys/unix"
)

// execve prepares the exec target and hands the load to the stub. It resolves
// the program within the root (following #! scripts to their interpreter),
// computes the svc sites for the program and its dynamic linker, packs the
// host paths plus any argv prefix a script adds into the channel scratch, and
// replies repExec. The stub reads the rest of argv and the environment from
// the guest's own arrays. It returns true when it has replied repExec (the
// caller must not reply again); false on failure, with the errno already in
// page.ret so the guest's execve returns it (a shell's PATH search then tries
// the next directory).
func (g *dguest) execve(dirfd int64, pathAddr, argvAddr, envpAddr uint64, flags int64) bool {
	fail := func(e lxErrno) bool {
		g.ch.page.ret = errno(e)
		return false
	}
	t, e := g.execTarget(dirfd, pathAddr, argvAddr, flags)
	if e != 0 {
		return fail(e)
	}
	defer t.drop()
	prefix, skip, gp := t.prefix, t.skip, t.gp
	main := &t.src
	// The dynamic linker is resolved from the process root and opened through
	// the Namespace, the same as the program (execTarget) was.
	var interp *execSrc
	ip, ierr := main.interp()
	if ierr != nil {
		return fail(lxENOENT)
	}
	if ip != "" {
		po, e := g.openProgAt(lxAtFdcwd, ip)
		if e != 0 {
			return fail(lxENOENT) // the ELF's dynamic linker is missing
		}
		s, e := g.execSource(po)
		if e != 0 {
			return fail(lxENOENT)
		}
		defer s.release()
		interp = &s
	}
	mainSites, serr := g.writeExecSites(main)
	if serr != nil {
		return fail(lxENOEXEC)
	}
	interpSites := ""
	if interp != nil {
		interpSites, serr = g.writeExecSites(interp)
		if serr != nil {
			return fail(lxENOEXEC)
		}
	}
	fs := g.dfs
	// A non-PIE low-linked ET_EXEC must run in the VM (the HVF stub): the native
	// stub can't map it (the __PAGEZERO wall), and the in-place reload below is a
	// native-stub operation, so such a target always forces a fresh stub of the
	// right kind -- the per-exec backend handoff.
	target := backendFor(main)
	if target == backendHvf && !hvfAvailable() {
		return fail(lxENOEXEC)
	}
	fs.mu.Lock()
	// In-place reload is a native-stub operation, so it is only for a native
	// process execing a native target; any other combination (either side HVF
	// or the Rosetta host) respawns into a stub of the right kind.
	respawn := (g.ps.forked || g.ps.threads > 1 || g.ps.shared || target != backendNative || g.ps.hvf || g.ps.rosetta) && fs.run != nil
	layout := execLayout(t.b.pers, t.b.stack, g.cfg)
	fs.mu.Unlock()
	// The stub that loads the program, this one or the fresh one on this slot,
	// reads how to place it here.
	atomic.StoreUint32(&g.ch.page.alive, layout)
	if respawn {
		return g.execRespawn(&t, main, interp, mainSites, interpSites, prefix, argvAddr, skip, envpAddr, gp, target)
	}

	link := imgLink{mp: g.mp}
	defer link.done()
	host, err := link.add(main)
	if err != nil {
		return fail(lxENOMEM)
	}
	interpHost, err := link.add(interp)
	if err != nil {
		return fail(lxENOMEM)
	}
	strs := append([]string{host, interpHost, mainSites, interpSites, t.execfn}, prefix...)
	if !packStrings(g.scratch(), strs) {
		return fail(lxE2BIG)
	}
	if link.commit() != nil {
		return fail(lxENOMEM)
	}
	// Reading argv and detaching SysV segments use the channel scratch, so
	// the strings are packed again after them.
	var argv []string
	room := darwinArgMax
	if a, e := g.readArgv(argvAddr, &room); e == 0 {
		argv = append(prefix, a[min(int(skip), len(a)):]...)
	}
	g.mp.detachAll(g)
	g.mp.anon.reset()
	packStrings(g.scratch(), strs)

	g.closeExec() // drop close-on-exec fds; the rest survive the exec
	execHook(g)
	g.endRseq()
	g.execDone(&t)
	g.noteExec(gp, t.comm, argv, g.exePin(&t, namespace.Loc{}))
	g.dfs.mu.Lock()
	c, sec := *g.cred, uint64(b2i(g.ps.secure))<<32
	g.dfs.mu.Unlock()
	g.ch.page.args = [6]uint64{
		uint64(len(prefix)) | sec, argvAddr, skip, envpAddr,
		uint64(c.shown(c.ruid, false)) | uint64(c.shown(c.euid, false))<<32, uint64(c.shown(c.rgid, true)) | uint64(c.shown(c.egid, true))<<32,
	}
	g.ch.reply(repExec)
	return true
}

// elfMachine is the darwin backend's native guest machine. The backend also
// hosts the other architecture's guest (an x86-64 guest under Rosetta on Apple
// Silicon), detected per guest by guestIsX64, not by this constant.
const elfMachine = elf.EM_AARCH64

// elfMach is the ELF machine execve's checkELF requires: the guest's own, so an
// x86-64 guest (under Rosetta) execs x86-64 and an arm64 guest execs arm64.
// Cross-arch exec (x86-64 execing an arm64 binary, say) stays unsupported -- a
// different machine is rejected as ENOEXEC.
func elfMach(g *dguest) elf.Machine {
	if g.run != nil && g.run.x64 {
		return elf.EM_X86_64
	}
	return elfMachine
}

// execSource takes po, the program an exec runs, opened through the
// Namespace, over as what the stub loads, so no guest path is mapped to a host
// path outside the Namespace.
func (g *dguest) execSource(po progOpen) (execSrc, lxErrno) {
	s, err := openExecSrc(g.dfs.tmpDir, po, g.dfs.cloneOf)
	if err == errNotRegular {
		return execSrc{}, lxEACCES
	}
	if err != nil {
		return execSrc{}, osErrno(err)
	}
	return s, 0
}

// execSrcHead checks that s is something execve may run (a regular file with
// an execute bit; root needs only one) and returns its first bytes.
func (g *dguest) execSrcHead(s execSrc) ([]byte, lxErrno) {
	if s.fi.Mode().Perm()&0o111 == 0 {
		return nil, lxEACCES
	}
	b, err := s.head()
	if err != nil {
		return nil, lxEIO
	}
	return b, 0
}

// runInfo is what starting another stub process needs: the signed stub, the
// shared channel file, the run's process group (teardown kills it whole) and
// the run's stdio.
type runInfo struct {
	stub, hvfStub, chanPath string // stub = the guest's map+rewrite stub; hvfStub = VM (HVF)
	rosettaStub             string // the Rosetta host's launcher where Rosetta is present, else empty
	x64                     bool   // the guest is x86-64 (runs in the x86-64 stub, under Rosetta on Apple Silicon)
	pgid                    int
	stdin, stdout, stderr   *os.File
	mainGone                func(error)         // pid 1's stub is gone: the run is over
	pool, rpool             stubPool            // parked native and Rosetta host stubs
	sites                   map[[32]byte]string // exec site files by content, under dfs.mu
	life                    *os.File            // the stubs' fd 4: EOF when the supervisor is gone
	broker                  *broker             // the stubs' bootstrap port: their mailboxes, for fork
}

// spawn starts a stub process in the run's process group. When that group is
// gone with its last member (pid 1's first stub, say) it starts a new group
// and makes it the run's. mu guards run.pgid.
//
// The new stub gets its own fdlink pairing (mem_darwin.go) as fd 3.
// stubFor returns the signed stub for a backend: the HVF (VM) stub or the
// Rosetta host for a guest that needs one (a non-PIE low ET_EXEC), else the
// native map-and-rewrite stub.
func (run *runInfo) stubFor(b backend) string {
	switch b {
	case backendHvf:
		return run.hvfStub
	case backendRosetta:
		return run.rosettaStub
	}
	return run.stub
}

func (run *runInfo) spawn(stub string, args []string, imgs []*os.File, mu *sync.Mutex) (*stubCmd, *memProc, error) {
	mp, link, err := newMemProc()
	if err != nil {
		return nil, nil, err
	}
	defer link.Close()
	mu.Lock()
	pgid := run.pgid
	mu.Unlock()
	cmd, err := run.startStub(stub, args, pgid, link, imgs)
	if err == nil {
		return cmd, mp, nil
	}
	if cmd, err = run.startStub(stub, args, 0, link, imgs); err != nil {
		unix.Close(mp.sock)
		return nil, nil, err
	}
	mu.Lock()
	run.pgid = cmd.Process.Pid
	mu.Unlock()
	return cmd, mp, nil
}

// startStub starts a stub process with args in process group pgid (0: a new
// group). Its own environment is empty; the guest's travels in args.
func (run *runInfo) startStub(stub string, args []string, pgid int, link *os.File, imgs []*os.File) (*stubCmd, error) {
	files := append([]*os.File{run.stdin, run.stdout, run.stderr, link, run.life}, imgs...)
	cmd := &stubCmd{Path: stub, Args: args, Files: files, Pgid: pgid, Bootstrap: run.broker.port, Rosetta: stub == run.rosettaStub}
	return cmd, cmd.Start()
}

// isMainStub reports whether ospid is pid 1's current stub.
func (fs *dfs) isMainStub(ospid int) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	p := fs.pt[1]
	return p != nil && p.ospid == ospid
}

// execRespawn runs an execve in a process whose stub cannot load the new
// program in place: one that came from fork (Darwin keeps x18 intact only for
// a process image exec'd from the stub binary, and the guest's GCC-built code
// uses x18) or one with other threads (exec must end them). The supervisor
// ends the old stub and starts a fresh one on the same channel slot, which
// loads the program and enters it; the guest pid, fds and registry entry
// carry over. argv and envp are read from the old image first, so a bad
// pointer still fails the call with EFAULT. A CLONE_VM child's old stub is
// its parent's: only its thread there ends.
func (g *dguest) execRespawn(t *execTarget, main, interp *execSrc, mainSites, interpSites string, prefix []string, argvAddr, skip, envpAddr uint64, gp string, target backend) bool {
	fail := func(e lxErrno) bool {
		g.ch.page.ret = errno(e)
		return false
	}
	room := darwinArgMax
	argv, e := g.readArgv(argvAddr, &room)
	if e != 0 {
		return fail(e)
	}
	envv, e := g.readArgv(envpAddr, &room)
	if e != 0 {
		return fail(e)
	}
	argv = append(prefix, argv[min(int(skip), len(argv)):]...)
	if len(argv) == 0 {
		argv = []string{""} // Linux runs an argv-less exec with argv = { "" }
	}
	if e := checkArgs(argv, envv, t.execfn, min(argLimit(t.b.stack), darwinArgMax)); e != 0 {
		return fail(e)
	}

	// Past the point of no return.
	fs := g.dfs
	shared := g.sharedStub()
	if !shared {
		g.mp.detachAll(g) // the SysV attachments of a shared address space stay its parent's
		g.mp.anon.reset()
	}
	execHook(g)
	g.endRseq()
	fs.mu.Lock()
	old := g.ps.ospid
	atomic.StoreUint64(&g.ch.page.rip, 0)
	for _, p := range fs.procs {
		if p.ps == g.ps {
			p.ospid = 0 // the old stub's end must not end the process: takeOverGroup retires its threads
		}
	}
	g.ps.ospid = 0 // nor the run's watcher pid 1's
	g.ps.shared = false
	g.ps.hvf, g.ps.rosetta = target == backendHvf, target == backendRosetta // this process's new backend, for its next exec's choice
	fs.mu.Unlock()
	var ru rusage
	if shared {
		g.endSharedThread()
	} else {
		ru = hostRusage(old)
		g.ch.page.nr = dwExit
		g.ch.page.args = [6]uint64{}
		g.ch.reply(repHost)
		fs.awaitStubGone(old)
	}
	if execStubGoneHook != nil {
		execStubGoneHook(g)
	}
	g.takeOverGroup()
	g.closeExec() // once the other threads have gone, as Linux after de_thread
	fs.mu.Lock()
	g.ps.execing = false
	fs.mu.Unlock()
	g.execDone(t)
	g.noteExec(gp, t.comm, argv, g.exePin(t, namespace.Loc{}))

	fs.mu.Lock()
	c, sec := *g.cred, uint64(b2i(g.ps.secure))<<32
	fs.mu.Unlock()
	pg := g.ch.page
	pg.state, pg.kind, pg.stubSleep, pg.supSleep, pg.rip = 0, 0, 0, 0, 0
	run := fs.run
	slotOff := uint64(g.slot * slotSize)
	uids, gids := uint64(c.shown(c.ruid, false))|uint64(c.shown(c.euid, false))<<32, uint64(c.shown(c.rgid, true))|uint64(c.shown(c.egid, true))<<32
	var cmd *stubCmd
	var mp *memProc
	var err error
	if pool := fs.poolFor(target); pool != nil {
		if p := fs.takePooled(pool); p != nil {
			link := imgLink{mp: p.mp}
			host, herr := link.add(main)
			interpHost, ierr := link.add(interp)
			job := []string{fmt.Sprintf("%x", slotOff), fmt.Sprintf("%x", uids), fmt.Sprintf("%x", gids),
				fmt.Sprintf("%x", uint64(len(argv))|sec), host, interpHost, mainSites, interpSites, t.execfn}
			if herr == nil && ierr == nil && link.commit() == nil && p.assign(fs, append(append(job, argv...), envv...)) {
				cmd, mp = p.cmd, p.mp
			} else {
				p.mp.release(g)
			}
			link.done()
		}
	}
	if cmd == nil {
		link := imgLink{base: stubImageFd}
		var host, interpHost string
		if host, err = link.add(main); err == nil {
			interpHost, err = link.add(interp)
		}
		marker := fmt.Sprintf("lc-stub@%x@%x@%x@%x", slotOff, uids, gids, uint64(len(argv))|sec)
		args := append(append([]string{marker, run.chanPath, host, interpHost, mainSites, interpSites, t.execfn}, argv...), envv...)
		if err == nil {
			if cmd, mp, err = run.spawn(run.stubFor(target), args, link.files, &fs.mu); err == nil {
				err = link.commit()
			}
		}
		link.done()
		if err == nil {
			fs.noteStub(cmd.Process.Pid)
			fs.wg.Add(1)
			go func() {
				defer fs.wg.Done()
				err := cmd.Wait()
				fs.stubEnded(cmd.Process.Pid)
				if fs.isMainStub(cmd.Process.Pid) {
					run.mainGone(err)
				}
			}()
		}
	}
	if err != nil {
		// The process has no stub any more: it dies as Linux kills a process
		// whose exec fails past the point of no return.
		if g.cfg.Trace != nil {
			fmt.Fprintf(g.cfg.Trace, "[pid %d] exec: starting a stub: %v\n", g.pid, err)
		}
		if g.ps.tgid == 1 {
			run.mainGone(err)
		}
		fs.setKillSig(g.ps.tgid, lxSigkill)
		fs.mu.Lock()
		if p := fs.procs[g.pid]; p != nil && p.stop != nil {
			closeStop(p.stop)
		}
		fs.mu.Unlock()
		return true
	}
	if g.cfg.Trace != nil {
		fmt.Fprintf(g.cfg.Trace, "[pid %d] exec in a fresh stub, ospid %d -> %d\n", g.pid, old, cmd.Process.Pid)
	}
	g.mp = g.mp.renew(g, mp)
	fs.mu.Lock()
	g.ps.ospid = cmd.Process.Pid
	g.ps.forked = false
	g.ps.ruPrev = g.ps.ruPrev.plus(ru)
	if p := fs.procs[g.pid]; p != nil {
		p.ospid = cmd.Process.Pid
	}
	ending := fs.ending
	fs.mu.Unlock()
	fs.bindStub(cmd.Process.Pid)
	// A kill that came while the process had no stub found nothing to kill,
	// and neither did the run's teardown (killAll) if it swept then.
	if ending || fs.sigs().killedBy(g.ps.tgid) != 0 {
		unix.Kill(cmd.Process.Pid, unix.SIGKILL)
	}
	return true
}

// darwinArgMax is kern.argmax: what a host exec can carry.
const darwinArgMax = 1 << 20

// cloneOf is the run's one clone of a host program per file version (mk
// makes it), removed with the run.
func (fs *dfs) cloneOf(fi os.FileInfo, mk func() (string, error)) (string, error) {
	dev, ino := HostDevIno(fi)
	key := sha256.Sum256(fmt.Appendf(nil, "fexec %d %d %d %d", dev, ino, fi.Size(), fi.ModTime().UnixNano()))
	fs.mu.Lock()
	p, ok := fs.run.sites[key]
	fs.mu.Unlock()
	if ok {
		return p, nil
	}
	p, err := mk()
	if err != nil || p == "" {
		return p, err
	}
	fs.addTmp(p)
	fs.mu.Lock()
	if fs.run.sites == nil {
		fs.run.sites = map[[32]byte]string{}
	}
	fs.run.sites[key] = p
	fs.mu.Unlock()
	return p, nil
}

// The channel page's alive word tells the stub that runs an exec how to lay
// the program out (stub/macos/chan.zig): unrandomized (personality
// ADDR_NO_RANDOMIZE), the legacy layout (ADDR_COMPAT_LAYOUT), whether the run
// refuses writable+executable memory (Config.RejectRWX), which the loader
// cannot ask, whether the guest's syscalls stay raw (Config.NoRewrite), and the
// stack's rlimit in MiB from bit 8, all ones for none, which sizes the gap the
// mmap area leaves below the stack and on arm64 makes the layout legacy too.
const (
	layoutNorand    = 1
	layoutCompat    = 2
	layoutRejectRWX = 4
	layoutNoRewrite = 8
	layoutRlimShift = 8
	layoutRlimInf   = 0xffffff
)

// runLayout is the part of the layout the run's Config sets.
func runLayout(cfg Config) uint32 {
	var l uint32
	if cfg.RejectRWX {
		l |= layoutRejectRWX
	}
	if cfg.NoRewrite {
		l |= layoutNoRewrite
	}
	return l
}

func execLayout(personality uint32, rlimStack uint64, cfg Config) uint32 {
	l := runLayout(cfg)
	if personality&addrNoRandomize != 0 {
		l |= layoutNorand
	}
	if personality&addrCompatLayout != 0 {
		l |= layoutCompat
	}
	mib := uint64(layoutRlimInf)
	if rlimStack != rlimInf {
		mib = min(rlimStack>>20, layoutRlimInf-1)
	}
	return l | uint32(mib)<<layoutRlimShift
}
