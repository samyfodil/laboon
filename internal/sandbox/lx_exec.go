//go:build darwin || linux || windows

package sandbox

import (
	"bytes"
	"debug/elf"
	"fmt"
	"path"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/namespace"
)

// execve's host-neutral half: resolving the program (and its #! chain), the
// argument vectors, and retiring the process's other threads.

// execTarget is a resolved execve.
type execTarget struct {
	gp     string   // the program's guest path
	execfn string   // the filename the exec was given, as AT_EXECFN names it: the path, or /dev/fd/<dirfd>[/<path>]
	comm   string   // the task name the exec gives: the path's last part as the caller named it
	src    execSrc  // the ELF that runs, as the host reads it
	prefix []string // argv a #! chain adds
	skip   uint64   // guest argv entries the prefix replaces
	elf    string   // the guest path of the ELF that runs, when it was found by path
	from   *dfile   // the descriptor the ELF runs from (AT_EMPTY_PATH, proc-fd), referenced until drop or exePin
	b      bprm     // the credentials and the rest the ELF's exec gives
	file   execFile // what they were computed from
}

// drop releases the descriptor t holds, if exePin has not taken it.
func (t *execTarget) drop() {
	t.src.release()
	if t.from != nil {
		t.from.unref()
		t.from = nil
	}
}

// exePin is what /proc/<pid>/exe holds of the program an exec ran: an O_PATH
// description of the descriptor's file when it ran one (its name may be gone),
// else of loc, the file the loader opened, else of the file at the ELF's path.
// An unnamed file (a memfd, an O_TMPFILE file) has no node to reopen: the link
// holds a read-only description of the file itself, as Linux's exe_file does,
// so a reopen shares its seals. nil leaves the link path-based.
func (g *dguest) exePin(t *execTarget, loc namespace.Loc) *dfile {
	var p *dfile
	if d := t.from; d != nil {
		t.from = nil
		if d.fx.unnamed && d.vf != nil {
			if p, e := (regOps{}).reopen(g, d, lxORdonly); e == 0 && p != d {
				d.unref()
				p.refs.Store(1)
				return p
			}
			return d
		}
		switch {
		case d.path.Node != nil:
			p = pathDesc(d.path, d.gp)
		case d.vn != nil:
			p = pathDesc(namespace.Loc{Node: d.vn, Path: d.gp}, d.gp)
		}
		d.unref()
	} else if loc.Node != nil {
		p = pathDesc(loc, t.elf)
	} else if loc, err := g.vns().Resolve(t.elf, true); err == nil {
		p = pathDesc(loc, t.elf)
	}
	if p != nil {
		p.refs.Store(1)
	}
	return p
}

const maxArgStrlen = 32 * 4096 // Linux's MAX_ARG_STRLEN

// codeSpan is how many of a mapping's length bytes from off its file of size
// holds, which is all that is read: past the file's end the fresh region's
// zeros stand, however long a mapping the guest asks for.
func codeSpan(size, off int64, length uint64) int {
	if off < 0 || off >= size {
		return 0
	}
	return int(min(uint64(size-off), length))
}

const (
	maxInterpDepth = 4 // nested #! levels Linux follows before ELOOP
	binprmBuf      = 256
)

// hasArgv0 reports whether the guest's argv has at least one entry.
func (g *dguest) hasArgv0(argvAddr uint64) bool {
	if argvAddr == 0 {
		return false
	}
	b, err := g.readMem(argvAddr, 8)
	return err == nil && le64(b) != 0
}

// checkELF accepts a 64-bit little-endian executable or PIE for the guest's
// machine.
func checkELF(h []byte, want elf.Machine) lxErrno {
	if len(h) < 64 || !bytes.HasPrefix(h, []byte(elf.ELFMAG)) ||
		elf.Class(h[elf.EI_CLASS]) != elf.ELFCLASS64 || elf.Data(h[elf.EI_DATA]) != elf.ELFDATA2LSB {
		return lxENOEXEC
	}
	typ := elf.Type(uint16(h[16]) | uint16(h[17])<<8)
	mach := elf.Machine(uint16(h[18]) | uint16(h[19])<<8)
	if mach != want || typ != elf.ET_EXEC && typ != elf.ET_DYN {
		return lxENOEXEC
	}
	return 0
}

// readArgv reads a NULL-terminated guest string vector (argv, envp); a NULL
// vector is empty. Each peek stays within one page: a peek that ran into an
// unmapped page would fault the stub, not fail. Each entry is charged to room
// as it is read, and the read fails with E2BIG once room is spent or a string
// reaches maxArgStrlen, as the kernel's copy_strings does, so a vector of
// pointers to one long string costs no more than room.
func (g *dguest) readArgv(addr uint64, room *int) ([]string, lxErrno) {
	var out []string
	if addr == 0 {
		return nil, 0
	}
	for a := addr; ; {
		n := min(uint64(scratchLen), strPage-(a&(strPage-1))) &^ 7
		if n == 0 {
			n = 8
		}
		b, err := g.readMem(a, int(n))
		if err != nil {
			return nil, lxEFAULT
		}
		for k := 0; k+8 <= len(b); k += 8 {
			p := le64(b[k:])
			if p == 0 {
				return out, 0
			}
			s, err := g.readCStrN(p, min(maxArgStrlen, max(*room, 0)))
			if err != nil {
				return nil, lxEFAULT
			}
			if *room -= len(s) + 1 + 8; *room < 0 || len(s) >= maxArgStrlen {
				return nil, lxE2BIG
			}
			out = append(out, s)
		}
		a += n
	}
}

// readCStrN is readCStr with a caller-chosen bound.
func (g *dguest) readCStrN(addr uint64, max int) (string, error) {
	var b []byte
	for len(b) < max {
		a := addr + uint64(len(b))
		chunk := uint64(scratchLen)
		if toPage := strPage - (a & (strPage - 1)); toPage < chunk {
			chunk = toPage
		}
		buf := g.ioBuf(int(chunk))
		if err := g.getBuf(a, buf); err != nil {
			return "", err
		}
		if i := indexByte(buf, 0); i >= 0 {
			return string(append(b, buf[:i]...)), nil
		}
		b = append(b, buf...)
	}
	return string(b), nil
}

// takeOverGroup retires the process's other threads at an exec. A non-leader
// thread that execs becomes the leader, with the process's pid as its tid, as
// on Linux; the old leader's serve loop then ends without ending the process.
// It returns the retired threads: where they share the exec's stub, their host
// threads must be gone before its address space is cleared, and their slots
// stay held (slotPin) until the caller has awaited them (unpinSlot). The
// thread's robust list goes with its old image, as Linux drops it at exec.
func (g *dguest) takeOverGroup() []retiree {
	g.robust[0].Store(0)
	g.robust[1].Store(0)
	type wake struct {
		tid  int
		ch   *hostChan
		stop chan struct{}
		slot int
	}
	var wakes []wake
	fs := g.dfs
	fs.mu.Lock()
	ps := g.ps
	// As de_thread holds the group still: a clone in flight finishes first (its
	// parent retired mid-clone would leave a registered child no host thread
	// ever runs), and none starts until the exec is done with the others.
	for ps.cloning > 0 {
		fs.cond.Wait()
	}
	ps.execing = true
	for tid, p := range fs.procs {
		if p.ps == ps && tid != g.pid {
			w := wake{tid, p.ch, p.stop, -1}
			if execPinsSlots && p.ch != nil && p.g != nil {
				if fs.slotPin == nil {
					fs.slotPin = map[int]bool{}
				}
				w.slot = p.g.slot
				fs.slotPin[w.slot] = false
			}
			wakes = append(wakes, w)
		}
	}
	// Linux threads share a process stop channel. Retiring the old image's
	// siblings closes it, so the exec survivor must get a fresh one first.
	// Otherwise later blocking calls (notably vfork) see a dead process even
	// though this thread is running the new image. Other hosts may already
	// have replaced the channel when they moved exec into a new stub.
	if me := fs.procs[g.pid]; me != nil && me.stop != nil {
		for _, w := range wakes {
			if w.stop == me.stop {
				me.stop = make(chan struct{})
				g.ch.stop = me.stop
				break
			}
		}
	}
	// The retired threads' children pass to this one, their parent-death
	// signals sent as de_thread's exits send them; its own follow its new tid.
	gone := map[int]*creds{}
	for _, w := range wakes {
		if d := fs.procs[w.tid]; d != nil && d.g != nil {
			gone[w.tid] = d.g.cred
		}
	}
	deaths := fs.orphan(ps, func(p int) *creds { return gone[p] }, func() (int, int) { return ps.tgid, ps.tgid })
	for _, c := range fs.pt {
		if c.ppid == ps.tgid && c.ptid == g.pid {
			c.ptid = ps.tgid
		}
	}
	old := g.pid
	if g.isThread {
		me := fs.procs[g.pid]
		delete(fs.procs, g.pid)
		delete(ps.comm, g.pid)
		ps.ns.deregister(g.pid) // the thread's tid is gone; the process keeps its tgid
		fs.procs[ps.tgid] = me
		g.pid, g.isThread = ps.tgid, false
	}
	if fs.tracing != nil {
		fs.tracing.takeOver(g, old)
	}
	shown := ps.ns.seen(ps)
	fs.mu.Unlock()
	var held []retiree
	for _, w := range wakes {
		fs.retire(w.tid, w.stop, w.ch)
		if w.ch != nil {
			held = append(held, retiree{w.ch, w.slot})
		}
	}
	fs.sigTakeOver(old, ps.tgid, shown)
	sendDeaths(fs, deaths)
	return held
}

// A retiree is a thread an exec retired: its channel, and its slot, which the
// exec holds (slotPin) until done awaiting it, or -1.
type retiree struct {
	ch   *hostChan
	slot int
}

// execDirSuffix fails an exec path that ends in "/", "/." or "/..": its last
// component must then be a directory (ENOTDIR otherwise), and a directory is
// not executable.
func (g *dguest) execDirSuffix(dirfd int64, prog string) lxErrno {
	base := prog
	for {
		switch {
		case len(base) > 1 && strings.HasSuffix(base, "/"):
			base = base[:len(base)-1]
		case strings.HasSuffix(base, "/."):
			base = base[:len(base)-2]
		case strings.HasSuffix(base, "/.."):
			base = base[:len(base)-3]
		default:
			if base == prog {
				return 0
			}
			if base == "" {
				base = "/"
			}
			loc, e := g.walkLocAt(dirfd, base, true)
			if e != 0 {
				return e
			}
			fi, e := g.lstatFound(loc)
			if e != 0 {
				return e
			}
			if !fi.IsDir() {
				return lxENOTDIR
			}
			return lxEACCES
		}
	}
}

// descExec is the program file for execing the open file d names: an
// execveat(AT_EMPTY_PATH) or a /proc/<pid>/fd/<n>. It checks the file is
// regular and executable by the descriptor's own inode rather than by a path
// that may already be gone (crun bind-mounts its binary, O_PATHs it, then
// unmounts and unlinks the name before execing the fd).
func (g *dguest) descExec(d *dfile) (progOpen, lxErrno) {
	if d.isDir || d.ev != nil || d.ep != nil || d.sk != nil || d.sf != nil || d.tfd != nil || d.pid != 0 || g.noexecDesc(d) {
		return progOpen{}, lxEACCES
	}
	po, e := g.descProg(d)
	if e != 0 {
		return progOpen{}, e
	}
	if e := g.progExec(po); e != 0 {
		po.release()
		return progOpen{}, e
	}
	l := namespace.Loc{FS: d.nfs, Node: d.vn}
	if l.Node == nil {
		l = d.path
	}
	if l.Node != nil && g.dfs.busy.busy(l) {
		po.release()
		return progOpen{}, lxETXTBSY
	}
	return po, 0
}

// progExec checks that the open program file po is a regular file the caller
// may execute, by the file itself rather than by any name of it.
func (g *dguest) progExec(po progOpen) lxErrno {
	fi, err := po.f.Stat()
	switch {
	case err != nil:
		return osErrno(err)
	case !fi.Mode().IsRegular():
		return lxEACCES
	}
	if c, ok := g.fsCred(); ok && !g.dacFile(&c, fi, mayExec) {
		return lxEACCES
	}
	if po.loc.Node != nil && g.mountFlagsOf(po.loc)&msNoexec != 0 {
		return lxEACCES
	}
	return 0
}

// execTarget resolves an execve's program within the root, following #!
// scripts to their interpreter: argv becomes prefix ++ guest argv[skip:].
// src is the host's handle on the ELF that finally runs (execSource).
func (g *dguest) execTarget(dirfd int64, pathAddr, argvAddr uint64, flags int64) (execTarget, lxErrno) {
	var t execTarget
	fail := func(e lxErrno) (execTarget, lxErrno) { return t, e }
	if flags&^(lxAtSymlinkNofollow|lxAtEmptyPath) != 0 {
		return fail(lxEINVAL)
	}
	prog, rerr := g.readCStr(pathAddr)
	if rerr != nil {
		return fail(lxEFAULT)
	}
	var gp, filename string
	var fexec progOpen // AT_EMPTY_PATH / proc-fd: run this open file, not whatever its path names now
	defer func() { fexec.release() }()
	var fexecChecked bool
	var from *dfile
	switch {
	case prog == "" && flags&lxAtEmptyPath == 0:
		return fail(lxENOENT)
	case prog == "":
		if dirfd == lxAtFdcwd {
			return fail(lxEACCES)
		}
		d, ok := g.ft.get(int(dirfd))
		if !ok {
			return fail(lxEBADF)
		}
		po, e := g.descExec(d)
		if e != 0 {
			return fail(e)
		}
		gp, filename, fexec, fexecChecked, from = d.gp, fmt.Sprintf("/dev/fd/%d", dirfd), po, true, d
		t.comm = path.Base(d.gp) // as Linux, the file's own name, not the fd's
	default:
		t.comm = path.Base(prog)
		if len(prog) >= 4096 {
			return fail(lxENAMETOOLONG)
		}
		if e := g.execDirSuffix(dirfd, prog); e != 0 {
			return fail(e)
		}
		// A /proc/<pid>/fd/<n> (or /dev/fd/<n>) names its open file, so it is
		// found without following it; any other symlink is followed unless
		// AT_SYMLINK_NOFOLLOW.
		loc, e := g.walkLocAt(dirfd, prog, false)
		if e != 0 {
			return fail(e)
		}
		if fdOfLink(loc.Node) == nil && loc.Node != nil && loc.Node.Kind() == core.Symlink && flags&lxAtSymlinkNofollow == 0 {
			if loc, e = g.walkLocAt(dirfd, prog, true); e != 0 {
				return fail(e)
			}
		}
		defer core.Hold(loc.Node)()
		walked(g, "exec", loc)
		d := fdOfLink(loc.Node)
		switch {
		case loc.Node == nil:
			return fail(lxENOENT)
		case d != nil:
		case loc.Node.Kind() == core.Symlink && flags&lxAtSymlinkNofollow != 0:
			return fail(lxELOOP)
		case loc.Node.Kind() == core.Symlink:
			return fail(lxEACCES) // a magic link to no file (a namespace's)
		}
		if d != nil {
			// A /proc/<pid>/fd/<n> (or /dev/fd/<n>) is run from the descriptor,
			// as execve of that magic link does on Linux, whatever its file's
			// names are now: a memfd, an unlinked or a renamed file. This is how
			// laboon's own stub is launched (memfd + exec /proc/self/fd/N), so it
			// lets a guest run laboon under laboon.
			po, e := g.descExec(d)
			if e != 0 {
				return fail(e)
			}
			gp, filename, fexec, fexecChecked, from = d.gp, prog, po, true, d
			break
		}
		if fexec, e = g.openProgLoc(loc); e != 0 {
			return fail(e)
		}
		gp = loc.Path
		filename = prog
		if dirfd != lxAtFdcwd && !path.IsAbs(prog) {
			filename = fmt.Sprintf("/dev/fd/%d/%s", dirfd, prog)
		}
	}

	t.execfn = filename
	var prefix []string
	skip := uint64(0)
	argc0 := g.hasArgv0(argvAddr)
	cur := gp
	for depth := 0; ; depth++ {
		po := fexec
		fexec = progOpen{}
		if !(depth == 0 && fexecChecked) {
			if e := g.progExec(po); e != 0 {
				po.release()
				return fail(e)
			}
			// Linux's execve refuses a program open for writing
			// (deny_write_access).
			if po.loc.Node != nil && g.dfs.busy.busy(po.loc) {
				po.release()
				return fail(lxETXTBSY)
			}
		}
		s, e := g.execSource(po)
		if e != 0 {
			return fail(e)
		}
		failS := func(e lxErrno) (execTarget, lxErrno) {
			s.release()
			return fail(e)
		}
		head, e := g.execSrcHead(s)
		if e != 0 {
			return failS(e)
		}
		if !bytes.HasPrefix(head, []byte("#!")) {
			if e := checkELF(head, elfMach(g)); e != 0 {
				return failS(e)
			}
			where := po.loc
			if depth == 0 && fexecChecked {
				where = from.mountLoc()
			}
			if t.file, e = g.execFileOf(s.po, where); e != 0 {
				return failS(e)
			}
			t.src, t.elf = s, cur
			if depth == 0 {
				if from != nil {
					from.refs.Add(1)
					t.from = from
				}
			}
			break
		}
		s.release()
		if depth >= maxInterpDepth {
			return fail(lxELOOP)
		}
		line := head[2:]
		if nl := bytes.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
		}
		interp, arg := splitShebang(string(line))
		if interp == "" {
			return fail(lxENOEXEC)
		}
		np := []string{interp}
		if arg != "" {
			np = append(np, arg)
		}
		np = append(np, filename)
		switch {
		case len(prefix) > 0:
			np = append(np, prefix[1:]...)
		case argc0:
			skip = 1
		}
		prefix = np
		filename = interp
		if fexec, e = g.openProgAt(lxAtFdcwd, interp); e != 0 {
			return fail(e)
		}
		cur = fexec.loc.Path
	}
	t.gp, t.prefix, t.skip = gp, prefix, skip
	b, e := g.execCreds(t.file)
	if e != 0 {
		t.drop()
		return execTarget{}, e
	}
	t.b = b
	return t, 0
}

// execFileOf is what the credentials an exec of the ELF po gives depend on:
// its attributes, read from the open file, and those of where, the mount it
// was found in.
func (g *dguest) execFileOf(po progOpen, where namespace.Loc) (execFile, lxErrno) {
	info, err := po.f.Stat()
	if err != nil {
		return execFile{}, osErrno(err)
	}
	f := execFile{a: info.Attr()}
	// A mount of another mount namespace, or whose superblock belongs to a
	// user namespace the caller is not in, is nosuid (mnt_may_suid).
	if m, ok := g.mountOf(where); where.FS != nil && ok {
		g.dfs.mu.Lock()
		in := m.owner.above(g.cred.userns)
		g.dfs.mu.Unlock()
		f.nosuid = m.flags&msNosuid != 0 || m.ns != g.mntns() || !in
		f.owner = m.owner
	}
	if c, ok := g.fsCred(); ok {
		f.unread = !dacPermits(&c, f.a.Uid, f.a.Gid, f.a.Mode&0o7777, false, mayRead)
	}
	return f, 0
}

// execCreds is the outcome for g's credentials of an exec of the program
// file f.
func (g *dguest) execCreds(f execFile) (bprm, lxErrno) {
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f.nnp = g.ps.noNewPrivs
	if pr := fs.ptraceRun(); pr != nil {
		f.tracer = pr.linkCred(g.pid)
	}
	f.shared = g.fsShared()
	return execCreds(g.cred, f, g.ps.personality, g.ps.rlim[rlimitStack].cur)
}

// fsShared is whether g's root, cwd and umask are shared with a task outside
// its thread group, which makes a privileged exec unsafe (check_unsafe_exec).
// The caller holds dfs.mu.
func (g *dguest) fsShared() bool {
	if g.pfs == nil {
		return false
	}
	n := int32(0)
	for _, p := range g.dfs.procs {
		if p.ps == g.ps && p.g != nil && p.g.pfs == g.pfs {
			n++
		}
	}
	return g.pfs.users.Load() > n
}
