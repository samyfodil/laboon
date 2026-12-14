//go:build darwin || linux || windows

package sandbox

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/bind"
	"github.com/samyfodil/laboon/filesystems/memfs"
	"github.com/samyfodil/laboon/filesystems/readonly"
	"github.com/samyfodil/laboon/stub/idle"
)

// An idle run (Config.Idle) starts no program of its own: its pid 1 is the
// init stub/idle builds, and Control.Exec runs programs in it as docker exec
// runs them in a container. The init forks each on request (lcSpawn), and the
// fork makes the child the exec's process: a session and process group of its
// own, the exec's credentials, its standard streams as fds 0-2 and nothing
// else open, and no parent in the run, as a process docker exec starts has
// none in its container. getppid reports 0, the supervisor learns of its exit
// and reaps it, and its orphans go to the init, which ignores SIGCHLD so they
// are reaped as they exit. The run's namespace, mounts, network, process table
// and limits are every exec's.

const (
	lcSpawn       = 0x4c430050 // (buf, size, errno of the last fork) -> the next program's size, or 0 once buf holds it
	lcSpawnFailed = 0x4c430051 // (step, errno): a spawned child could not run its program
)

// The steps a spawned child reports failing (stub/idle/idle.zig).
const (
	spawnStepDir  = 1
	spawnStepExec = 2
)

// idleInit is where an idle run's init is: at the top of its root, where a
// mount needs no directory of the root's.
const idleInit = "/.laboon-init"

// idleConfig makes cfg the run of the init: its program mounted at idleInit,
// run as root with no arguments.
func idleConfig(cfg Config) Config {
	mem := memfs.NewMemFS().(core.WriteFileSystem)
	n, err := mem.WriteFile(mem.Root(), path.Base(idleInit), core.CreateSpec{Kind: core.Reg, Mode: 0o755}, idle.Binary)
	if err == nil {
		cfg.Mounts = append(cfg.Mounts[:len(cfg.Mounts):len(cfg.Mounts)], Mount{Guest: idleInit, FS: readonly.ReadOnly(bind.Bind(mem, n))})
	}
	cfg.Args, cfg.User = []string{idleInit}, nil
	return cfg
}

// ExecConfig describes a program Control.Exec runs in an idle run.
type ExecConfig struct {
	// Args is the program's argv. Args[0] names it: a path, or a name looked
	// up on Env's PATH as execvp does.
	Args []string
	Env  []string
	// Dir is the working directory it starts in, the root if empty.
	Dir string
	// User is the credentials it runs as; nil is root.
	User *UserID
	// The standard streams, as Config's: a regular *os.File is the guest's
	// open file, any other reader or writer is joined to it through a pipe
	// the supervisor copies, and a nil reader or a nil or io.Discard writer is
	// the null device. A host terminal is refused: the caller's terminal is
	// never a guest's.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Terminal, when set, replaces the three: the program runs on a new
	// terminal of the run, /dev/pts/N, as Config.Terminal's, its session's
	// controlling terminal with its group in the foreground. The Terminal
	// ending its input hangs the terminal up (SIGHUP and SIGCONT to the
	// foreground group) and kills every process of the program's session.
	Terminal Terminal
}

// ErrNotIdle reports an Exec into a run that Config.Idle did not start.
var ErrNotIdle = errors.New("laboon: exec needs a run started idle")

// errRunEnded reports an exec the end of its run stopped.
var errRunEnded = errors.New("laboon: exec: the run ended")

// Exec runs a program in the idle run c controls, as docker exec does, and
// returns once it runs: its exec succeeded. An error reports a program that
// could not start (not found, not executable, a working directory it cannot
// enter, no room for its process), a run that has ended, or ErrNotIdle for one
// not idle or not yet up. When ctx ends, the program's process group is
// killed, as long as the program itself runs: what it leaves behind once it
// has exited stays.
func (c *Control) Exec(ctx context.Context, ec ExecConfig) (*Exec, error) {
	c.mu.Lock()
	sp, wasIdle := c.spawns, c.idle
	c.mu.Unlock()
	switch {
	case sp == nil && wasIdle:
		return nil, errRunEnded
	case sp == nil:
		return nil, ErrNotIdle
	}
	r, err := newSpawnReq(ec)
	if err != nil {
		return nil, err
	}
	if err := sp.submit(r); err != nil {
		r.io.finish()
		return nil, err
	}
	select {
	case <-r.ready:
	case <-ctx.Done():
		r.cancel(cancelled(ctx))
		<-r.ready
	}
	r.mu.Lock()
	running, err := r.running, r.err
	r.mu.Unlock()
	if !running {
		<-r.done
		if ctx.Err() != nil {
			return nil, cancelled(ctx)
		}
		if err == nil {
			err = errors.New("laboon: exec " + r.argv[0] + ": its process ended before the program ran")
		}
		return nil, err
	}
	if ctx.Err() != nil {
		r.kill()
		<-r.done
		return nil, cancelled(ctx)
	}
	e := &Exec{r: r, ctx: ctx}
	e.stop = context.AfterFunc(ctx, r.kill)
	return e, nil
}

// Exec is a program running in an idle run (Control.Exec).
type Exec struct {
	r    *spawnReq
	ctx  context.Context
	stop func() bool
}

// Wait waits for the program to exit and for the output it wrote to reach its
// writers; what processes it left behind write later is discarded. It returns
// the exit status, 128 plus the signal number for a program a signal killed,
// and for one its context's end killed 137 and an error wrapping the context's
// error, as Run does. A program the run's end killed reports 137 and an error.
func (e *Exec) Wait() (int, error) {
	r := e.r
	<-r.done
	e.stop()
	r.mu.Lock()
	status, killed, ended := r.status, r.killed, r.ended
	r.mu.Unlock()
	sig := status & 0x7f
	switch {
	case sig == sigKILL && killed:
		return cancelCode, cancelled(e.ctx)
	case sig == sigKILL && ended:
		return cancelCode, errRunEnded
	case sig != 0:
		return 128 + sig, nil
	}
	return status >> 8 & 0xff, nil
}

// Pid is the host process the program runs in, as Control.Pid is the run's:
// 0 once it has exited, or on a host that does not expose it (Windows).
func (e *Exec) Pid() int {
	r := e.r
	r.mu.Lock()
	ps, gone := r.ps, r.gone
	r.mu.Unlock()
	if ps == nil || gone {
		return 0
	}
	fs := r.sp.fs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return ps.ospid
}

// Signal sends sig to the program's process as a signal it can handle. It
// returns ESRCH once the program has exited.
func (e *Exec) Signal(sig os.Signal) error {
	n, err := linuxSignal(sig)
	if err != nil {
		return err
	}
	r := e.r
	r.mu.Lock()
	pid, gone := r.pid, r.gone
	r.mu.Unlock()
	sr := r.sp.fs.sigs()
	if gone || sr == nil {
		return syscall.ESRCH
	}
	p := sr.proc(pid)
	if p == nil {
		return syscall.ESRCH
	}
	if n != 0 {
		sr.send(p, nil, n, sigInfo{code: siKernel}, nil)
	}
	return nil
}

// spawnReq is one Exec: what the init's next fork runs, and its process once
// it has one.
type spawnReq struct {
	argv, env, paths []string
	dir              string
	cred             creds
	io               *execIO
	sp               *spawner
	filled           bool // on the init's thread: its next fork is this program

	mu        sync.Mutex
	pid       int     // its process, once forked
	ps        *pstate // that process's state
	running   bool    // it execed its program
	err       error   // why it is not running
	cancelErr error   // its context ended: the init drops it unforked
	killed    bool    // its context's end killed its process group
	ended     bool    // the run's end found it live
	gone      bool    // its process exited
	status    int     // that process's wait status

	ready     chan struct{} // closed once it runs its program or will not
	exited    chan struct{} // closed once its process is gone, or it will have none
	done      chan struct{} // closed once its output is delivered and its status final
	readyOnce sync.Once
	exitOnce  sync.Once
}

func newSpawnReq(ec ExecConfig) (*spawnReq, error) {
	if len(ec.Args) == 0 || ec.Args[0] == "" {
		return nil, &execError{op: "exec", name: "", e: lxENOENT}
	}
	for _, list := range [][]string{ec.Args, ec.Env, {ec.Dir}} {
		for _, s := range list {
			if strings.IndexByte(s, 0) >= 0 {
				return nil, &execError{op: "exec", name: ec.Args[0], e: lxEINVAL}
			}
		}
	}
	x, err := newExecIO(ec)
	if err != nil {
		return nil, err
	}
	env := ec.Env
	if env == nil {
		env = []string{}
	}
	r := &spawnReq{
		argv: ec.Args, env: env, paths: spawnPaths(ec.Args[0], env), dir: ec.Dir,
		cred: initCreds(ec.User), io: x,
		ready: make(chan struct{}), exited: make(chan struct{}), done: make(chan struct{}),
	}
	if c := x.terminal(); c != nil {
		c.hangup = r.hangup
	}
	return r, nil
}

// spawnPaths are the paths the child tries for program name, as execvp does:
// name itself if it has a slash, else name in each directory of env's PATH.
func spawnPaths(name string, env []string) []string {
	if strings.Contains(name, "/") {
		return []string{name}
	}
	dirs := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			dirs = v
		}
	}
	var out []string
	for d := range strings.SplitSeq(dirs, ":") {
		out = append(out, path.Join("/", d, name))
	}
	return out
}

// size is the length of the request as encode lays it out.
func (r *spawnReq) size() uint64 {
	n := 8 * (4 + len(r.paths) + 1 + len(r.argv) + 1 + len(r.env) + 1)
	if r.dir != "" {
		n += len(r.dir) + 1
	}
	for _, list := range [][]string{r.paths, r.argv, r.env} {
		for _, s := range list {
			n += len(s) + 1
		}
	}
	return uint64(n)
}

// encode lays the request out for the init at base: the directory (0 for
// none) and the null-terminated arrays of the paths to try, argv and envp,
// then the strings they point to.
func (r *spawnReq) encode(base uint64) []byte {
	b := make([]byte, r.size())
	slot := 4
	str := 8 * (4 + len(r.paths) + 1 + len(r.argv) + 1 + len(r.env) + 1)
	put := func(i int, v uint64) { put64(b[8*i:], v) }
	text := func(s string) uint64 {
		at := base + uint64(str)
		copy(b[str:], s)
		str += len(s) + 1
		return at
	}
	list := func(ss []string) uint64 {
		at := base + uint64(8*slot)
		for _, s := range ss {
			put(slot, text(s))
			slot++
		}
		slot++
		return at
	}
	if r.dir != "" {
		put(0, text(r.dir))
	}
	put(1, list(r.paths))
	put(2, list(r.argv))
	put(3, list(r.env))
	return b
}

// table is the fd table of the request's child pid, forked by the init g: its
// standard streams at 0-2, under g's limit. A terminal is attached here, its
// session and foreground group the child's own.
func (r *spawnReq) table(g *dguest, pid int) *ftable {
	t := newFtable()
	g.ft.mu.Lock()
	t.max = g.ft.max
	g.ft.mu.Unlock()
	for fd, d := range r.io.files() {
		if d != nil {
			t.installAt(fd, d)
		}
	}
	if c := r.io.terminal(); c != nil {
		c.attach(g, t, pid)
	}
	return t
}

func (r *spawnReq) settle() { r.readyOnce.Do(func() { close(r.ready) }) }

// forked records the request's process. The caller holds dfs.mu.
func (r *spawnReq) forked(pid int, ps *pstate) {
	r.mu.Lock()
	r.pid, r.ps = pid, ps
	r.mu.Unlock()
}

// started records that the child execed the program. The caller holds dfs.mu.
func (r *spawnReq) started() {
	r.mu.Lock()
	r.running = r.err == nil
	r.mu.Unlock()
	r.settle()
}

// failed records the step the child could not take, before it exits.
func (r *spawnReq) failed(step int, e lxErrno) {
	x := &execError{op: "exec", name: r.argv[0], e: e}
	if step == spawnStepDir {
		x.op, x.name = "chdir", r.dir
	}
	r.mu.Lock()
	if r.err == nil {
		r.err = x
	}
	r.mu.Unlock()
}

// drop ends a request that will have no process.
func (r *spawnReq) drop(err error) {
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
	r.exit(lxSigkill)
}

// exit records the request's process gone with wait status status, or
// that it will have none.
func (r *spawnReq) exit(status int) {
	r.exitOnce.Do(func() {
		r.mu.Lock()
		r.gone, r.status = true, status
		r.mu.Unlock()
		r.settle()
		close(r.exited)
	})
}

// cancel is the end of Exec's context before the program runs: a queued
// request is dropped, one the init has is dropped as it comes back for the
// next, and a forked one killed.
func (r *spawnReq) cancel(err error) {
	r.mu.Lock()
	r.cancelErr = err
	r.mu.Unlock()
	if r.sp.unqueue(r) {
		r.drop(err)
		return
	}
	r.kill()
}

func (r *spawnReq) dropped() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cancelErr
}

// kill sends SIGKILL to the process group of the request's process while that
// process lives: once it has exited, what it left in its group stays.
func (r *spawnReq) kill() {
	r.mu.Lock()
	pid := r.pid
	live := pid != 0 && !r.gone
	if live {
		r.killed = true
	}
	r.mu.Unlock()
	if !live {
		return
	}
	fs := r.sp.fs
	for _, p := range fs.pidsInPgrp(pid) {
		procSignal(fs, p, sigKILL, sigInfo{code: siKernel})
	}
}

// hangup ends the session of the request's process once its Terminal is gone:
// its jobs, in groups of their own, go with it.
func (r *spawnReq) hangup() {
	r.mu.Lock()
	pid := r.pid
	r.mu.Unlock()
	if pid == 0 {
		return
	}
	fs := r.sp.fs
	for _, p := range fs.pidsInSession(pid) {
		procSignal(fs, p, sigKILL, sigInfo{code: siKernel})
	}
}

// finish delivers the output of the request's process once it is gone and
// lets Wait return, then waits for what its process left reading its pipes.
func (r *spawnReq) finish(sp *spawner) {
	defer sp.wg.Done()
	<-r.exited
	r.io.detach()
	close(r.done)
	r.io.wait()
	sp.mu.Lock()
	delete(sp.live, r)
	sp.mu.Unlock()
	r.io.release()
}

// spawner queues an idle run's execs for its init.
type spawner struct {
	fs      *dfs
	mu      sync.Mutex
	queue   []*spawnReq
	waiting *threadWait // the init's wait for the next request
	stopped bool
	live    map[*spawnReq]struct{} // submitted, not yet finished
	wg      sync.WaitGroup         // their finish
}

func (sp *spawner) submit(r *spawnReq) error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.stopped {
		return errRunEnded
	}
	r.sp = sp
	sp.queue = append(sp.queue, r)
	sp.live[r] = struct{}{}
	sp.wg.Add(1)
	go r.finish(sp)
	if sp.waiting != nil {
		sp.waiting.wake()
	}
	return nil
}

// unqueue takes r out of the queue, if the init has not taken it yet.
func (sp *spawner) unqueue(r *spawnReq) bool {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for i, q := range sp.queue {
		if q == r {
			sp.queue = append(sp.queue[:i], sp.queue[i+1:]...)
			return true
		}
	}
	return false
}

// next waits for the next request, for the init g.
func (sp *spawner) next(g *dguest) (*spawnReq, lxErrno) {
	tw, e := g.threadWait()
	if e != 0 {
		return nil, e
	}
	defer tw.release()
	for {
		sp.mu.Lock()
		if len(sp.queue) > 0 && !sp.stopped {
			r := sp.queue[0]
			sp.queue = sp.queue[1:]
			sp.mu.Unlock()
			return r, 0
		}
		sp.waiting = tw
		sp.mu.Unlock()
		e := g.block(tw, 0)
		sp.mu.Lock()
		sp.waiting = nil
		sp.mu.Unlock()
		if e != 0 {
			return nil, e
		}
	}
}

// stop refuses new requests and drops the queued ones: the run is ending.
// What is live is marked so, for its Wait to tell.
func (sp *spawner) stop() {
	sp.mu.Lock()
	sp.stopped = true
	q := sp.queue
	sp.queue = nil
	for r := range sp.live {
		r.mu.Lock()
		r.ended = true
		r.mu.Unlock()
	}
	sp.mu.Unlock()
	for _, r := range q {
		r.drop(errRunEnded)
	}
}

// end settles every request once the run is gone, whose processes went with
// it, stops what reads their pipes, and waits for them to finish.
func (sp *spawner) end() {
	sp.stop()
	sp.mu.Lock()
	for r := range sp.live {
		r.drop(errRunEnded)
	}
	for r := range sp.live {
		r.io.end()
	}
	sp.mu.Unlock()
	sp.wg.Wait()
}

// spawnNext serves the init's lcSpawn: it fails the request the init could
// not fork (errno e of its fork, or of the memory for the request), waits for
// the next one, and returns its size while buf, size bytes long, cannot hold
// it, else writes it there for the fork that follows.
func (g *dguest) spawnNext(buf, size uint64, e lxErrno) int64 {
	if !g.cfg.Idle || g.ps.tgid != 1 {
		return sErr(lxENOSYS)
	}
	if r := g.spawn; r != nil && (r.filled || e != 0) {
		g.spawn = nil
		if e == 0 {
			e = lxEAGAIN
		}
		r.drop(&execError{op: "fork", name: r.argv[0], e: e})
	}
	for {
		if g.spawn == nil {
			r, e := g.dfs.spawns.next(g)
			if e != 0 {
				return sErr(lxEINTR)
			}
			g.spawn = r
		}
		r := g.spawn
		if err := r.dropped(); err != nil {
			g.spawn = nil
			r.drop(err)
			continue
		}
		if n := r.size(); size < n {
			return int64(n)
		}
		if err := g.writeMem(buf, r.encode(buf)); err != nil {
			g.spawn = nil
			r.drop(&execError{op: "exec", name: r.argv[0], e: lxEFAULT})
			return sErr(lxEFAULT)
		}
		r.filled = true
		return 0
	}
}

// spawnFailed serves a spawned child's lcSpawnFailed: the step it could not
// take before it exits.
func (g *dguest) spawnFailed(step int, e lxErrno) int64 {
	g.dfs.mu.Lock()
	r, execed := g.ps.spawn, g.ps.execed
	g.dfs.mu.Unlock()
	if r == nil || execed {
		return sErr(lxENOSYS)
	}
	r.failed(step, e)
	return 0
}

func init() {
	regSys(lcSpawn, func(g *dguest, a [6]uint64) int64 { return g.spawnNext(a[0], a[1], lxErrno(a[2])) })
	regSys(lcSpawnFailed, func(g *dguest, a [6]uint64) int64 { return g.spawnFailed(int(a[0]), lxErrno(a[1])) })
}

// execError is a program an exec could not start, with the Linux errno why.
type execError struct {
	op, name string
	e        lxErrno
}

func (x *execError) Error() string {
	return "laboon: " + x.op + " " + x.name + ": " + errnoText(x.e)
}

func (x *execError) Is(target error) bool {
	switch x.e {
	case lxENOENT, lxENOTDIR:
		return target == fs.ErrNotExist
	case lxEACCES, lxEPERM:
		return target == fs.ErrPermission
	}
	return false
}

func errnoText(e lxErrno) string {
	switch e {
	case lxENOENT:
		return "no such file or directory"
	case lxENOTDIR:
		return "not a directory"
	case lxEACCES:
		return "permission denied"
	case lxEPERM:
		return "operation not permitted"
	case lxENOEXEC:
		return "exec format error"
	case lxE2BIG:
		return "argument list too long"
	case lxEAGAIN:
		return "resource temporarily unavailable"
	case lxENOMEM:
		return "cannot allocate memory"
	case lxELOOP:
		return "too many levels of symbolic links"
	case lxENAMETOOLONG:
		return "file name too long"
	case lxETXTBSY:
		return "text file busy"
	case lxEINVAL:
		return "invalid argument"
	}
	return "linux errno " + strconv.Itoa(int(e))
}
