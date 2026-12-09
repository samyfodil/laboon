//go:build darwin || linux || windows

package sandbox

import (
	"runtime"
	"time"
)

// Resource limits, usage accounting and scheduling attributes, kept per
// process in its pstate. Limits are inherited across fork and exec; the
// RLIMIT_NOFILE soft limit is enforced by the process's fd table. CPU usage is
// read from the host (proc_pid_rusage on the stub process).

const (
	lxSchedSetparam       = 118
	lxSchedSetscheduler   = 119
	lxSchedGetscheduler   = 120
	lxSchedGetparam       = 121
	lxSchedSetaffinity    = 122
	lxSchedGetaffinity    = 123
	lxSchedGetPriorityMax = 125
	lxSchedGetPriorityMin = 126
	lxSchedRrGetInterval  = 127
	lxSetpriority         = 140
	lxGetpriority         = 141
	lxTimes               = 153
	lxGetrlimit           = 163
	lxSetrlimit           = 164
	lxGetrusage           = 165

	rlimCount      = 16
	rlimInf        = ^uint64(0)
	rlimitStack    = 3
	rlimitMemlock  = 8
	rlimitNofil    = 7
	rlimitNice     = 13
	rlimitMsgqueue = 12
)

// timerMax is the most POSIX timers a process holds, which RLIMIT_SIGPENDING
// (resource 11) bounds below it.
const timerMax = 1 << 20

// nrOpen is the ceiling for a guest's RLIMIT_NOFILE, as fs.nr_open is on
// Linux: every guest descriptor holds one of the supervisor's, so a guest must
// not be able to take them all.
var nrOpen = nofileCeiling()

type rlimit struct{ cur, max uint64 }

func defaultRlimits() [rlimCount]rlimit {
	var r [rlimCount]rlimit
	for i := range r {
		r[i] = rlimit{rlimInf, rlimInf}
	}
	r[rlimitStack] = rlimit{8 << 20, rlimInf}
	r[4] = rlimit{0, rlimInf}                 // CORE
	r[6] = rlimit{rlimInf, rlimInf}           // NPROC: the host's own limit applies
	r[rlimitNofil] = rlimit{1024, 524288}     // NOFILE
	r[8] = rlimit{8 << 20, 8 << 20}           // MEMLOCK
	r[11] = rlimit{127516, 127516}            // SIGPENDING
	r[12] = rlimit{819200, 819200}            // MSGQUEUE
	r[13], r[14] = rlimit{0, 0}, rlimit{0, 0} // NICE, RTPRIO
	r[rlimitNofil].cur, r[rlimitNofil].max = min(r[rlimitNofil].cur, nrOpen), min(r[rlimitNofil].max, nrOpen)
	return r
}

// mayPrlimit is Linux's check_prlimit_permission of c against another task's
// credentials tc: c's real ids are all of tc's, or c has CAP_SYS_RESOURCE
// over tc's user namespace.
func (c *creds) mayPrlimit(tc *creds) bool {
	return is(c.ruid, tc.ruid) && is(c.ruid, tc.euid) && is(c.ruid, tc.suid) &&
		is(c.rgid, tc.rgid) && is(c.rgid, tc.egid) && is(c.rgid, tc.sgid) ||
		c.nsCapable(tc.userns, 24) // CAP_SYS_RESOURCE
}

// prlimit gets and/or sets one resource limit of process pid (0 = self).
// struct rlimit64 (and arm64's struct rlimit) is {u64 cur; u64 max}.
func (g *dguest) prlimit(pid int, res uint64, newAddr, oldAddr uint64) int64 {
	if res >= rlimCount {
		return sErr(lxEINVAL)
	}
	var nl rlimit
	if newAddr != 0 {
		b, err := g.argRead(newAddr, 16)
		if err != nil {
			return sErr(lxEFAULT)
		}
		nl = rlimit{le64(b), le64(b[8:])}
		if nl.cur > nl.max {
			return sErr(lxEINVAL)
		}
	}
	fs := g.dfs
	fs.mu.Lock()
	t, e := g.taskOf(pid)
	if e != 0 {
		fs.mu.Unlock()
		return sErr(e)
	}
	p := t.ps
	if t != g && !g.cred.mayPrlimit(t.cred) {
		fs.mu.Unlock()
		return sErr(lxEPERM)
	}
	old := p.rlim[res]
	if newAddr != 0 {
		switch {
		case nl.max > old.max && !g.cred.capable(24): // CAP_SYS_RESOURCE
			fs.mu.Unlock()
			return sErr(lxEPERM)
		case res == rlimitNofil && nl.max > nrOpen:
			fs.mu.Unlock()
			return sErr(lxEPERM)
		}
		p.rlim[res] = nl
		if res == rlimitNofil && p.ft != nil {
			p.ft.setMax(nl.cur)
		}
	}
	var tg *dguest
	if newAddr != 0 && res == rlimitStack {
		tg = g
		if pid != 0 && pid != g.tgid {
			tg = nil
			if d := fs.procs[pid]; d != nil {
				tg = d.g
			}
		}
	}
	fs.mu.Unlock()
	if tg != nil {
		tg.setStackLimit(nl.cur)
	}
	if oldAddr != 0 {
		var b [16]byte
		put64(b[0:], old.cur)
		put64(b[8:], old.max)
		if g.writeMem(oldAddr, b[:]) != nil {
			return sErr(lxEFAULT)
		}
	}
	return 0
}

func (t *ftable) setMax(cur uint64) {
	t.mu.Lock()
	if cur >= nrOpen {
		t.max = int(nrOpen)
	} else {
		t.max = int(cur)
	}
	t.mu.Unlock()
}

// ---- usage ------------------------------------------------------------------------

// rusage is the part of struct rusage the host can tell us: CPU times in ns,
// peak memory in KiB, and page-ins as major faults.
type rusage struct {
	utime, stime int64
	maxrss       int64
	majflt       int64
}

func (r rusage) plus(o rusage) rusage {
	return rusage{r.utime + o.utime, r.stime + o.stime, max(r.maxrss, o.maxrss), r.majflt + o.majflt}
}

// linux encodes the 144-byte arm64 struct rusage.
func (r rusage) linux() []byte {
	b := make([]byte, 144)
	put64(b[0:], uint64(r.utime/1e9))
	put64(b[8:], uint64(r.utime%1e9/1e3))
	put64(b[16:], uint64(r.stime/1e9))
	put64(b[24:], uint64(r.stime%1e9/1e3))
	put64(b[32:], uint64(r.maxrss))
	put64(b[72:], uint64(r.majflt))
	return b
}

// selfUsage is the calling process's usage now (RUSAGE_SELF).
func (g *dguest) selfUsage() rusage {
	g.dfs.mu.Lock()
	ospid, prev := g.ps.ospid, g.ps.ruPrev
	g.dfs.mu.Unlock()
	return hostRusage(ospid).plus(prev)
}

func (g *dguest) getrusage(who int64, addr uint64) int64 {
	var r rusage
	switch who {
	case 0, 1: // RUSAGE_SELF; RUSAGE_THREAD is the stub's (proc.zig) and lands here only as a fallback
		r = g.selfUsage()
	case -1: // RUSAGE_CHILDREN
		g.dfs.mu.Lock()
		r = g.ps.cru
		g.dfs.mu.Unlock()
	default:
		return sErr(lxEINVAL)
	}
	if g.writeMem(addr, r.linux()) != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

// times fills struct tms in USER_HZ (100) ticks and returns the elapsed ticks.
func (g *dguest) times(addr uint64) int64 {
	if addr != 0 {
		self := g.selfUsage()
		g.dfs.mu.Lock()
		ch := g.ps.cru
		g.dfs.mu.Unlock()
		const tick = 1e7
		var b [32]byte
		put64(b[0:], uint64(self.utime/tick))
		put64(b[8:], uint64(self.stime/tick))
		put64(b[16:], uint64(ch.utime/tick))
		put64(b[24:], uint64(ch.stime/tick))
		if g.writeMem(addr, b[:]) != nil {
			return sErr(lxEFAULT)
		}
	}
	return int64(time.Since(bootTime()) / (10 * time.Millisecond))
}

// ---- scheduling ---------------------------------------------------------------------

const (
	schedOther      = 0
	schedFifo       = 1
	schedRR         = 2
	schedBatch      = 3
	schedIdle       = 5
	schedResetFork  = 0x40000000
	prioProcess     = 0
	prioPgrp        = 1
	prioUser        = 2
	capSysNice      = 23
	affinityMaskLen = 8 // bytes: one long covers the host's CPUs
)

type schedState struct {
	nice      int
	policy    int
	prio      int
	resetFork bool
	ioprio    int
}

func hostCPUMask() uint64 {
	n := runtime.NumCPU()
	if n >= 64 {
		return ^uint64(0)
	}
	return uint64(1)<<n - 1
}

func defaultSched() schedState { return schedState{} }

// schedOf is g's scheduling state: a thread's own, the leader's its
// process's. The caller holds dfs.mu.
func (g *dguest) schedOf() *schedState {
	if g.sched != nil {
		return g.sched
	}
	return &g.ps.sched
}

// taskOf is the live task tid names in g's pid namespace (0 = the caller), as
// Linux's find_task_by_vpid, or ESRCH. The caller holds dfs.mu.
func (g *dguest) taskOf(tid int) (*dguest, lxErrno) {
	if tid == 0 {
		return g, 0
	}
	if tid > 0 {
		gt := g.ps.ns.globalOf(tid)
		if d := g.dfs.procs[gt]; gt != 0 && d != nil && d.g != nil && d.ps != nil && !d.ps.zombie {
			return d.g, 0
		}
	}
	return nil, lxESRCH
}

// schedFor is the scheduling state of task pid in g's pid namespace (0 = the
// caller); a zombie process's is its leader's. The caller holds dfs.mu.
func (g *dguest) schedFor(pid int) (*schedState, lxErrno) {
	if t, e := g.taskOf(pid); e == 0 {
		return t.schedOf(), 0
	}
	if p := g.dfs.pt[g.ps.ns.globalOf(pid)]; pid > 0 && p != nil {
		return &p.sched, 0
	}
	return nil, lxESRCH
}

// forked is the child's copy; SCHED_RESET_ON_FORK drops a real-time policy
// and a negative nice.
func (s schedState) forked() schedState {
	if s.resetFork {
		if s.policy == schedFifo || s.policy == schedRR {
			s.policy, s.prio = schedOther, 0
		}
		if s.nice < 0 {
			s.nice = 0
		}
		s.resetFork = false
	}
	return s
}

func prioRange(policy int) (lo, hi int, ok bool) {
	switch policy {
	case schedFifo, schedRR:
		return 1, 99, true
	case schedOther, schedBatch, schedIdle:
		return 0, 0, true
	}
	return 0, 0, false
}

func (g *dguest) readParam(addr uint64) (int, lxErrno) {
	if addr == 0 {
		return 0, lxEINVAL
	}
	b, err := g.readMem(addr, 4)
	if err != nil {
		return 0, lxEFAULT
	}
	return int(int32(le32(b))), 0
}

func (g *dguest) schedSetscheduler(pid int, policy int64, paramAddr uint64, keepPolicy bool) int64 {
	if pid < 0 {
		return sErr(lxEINVAL)
	}
	prio, e := g.readParam(paramAddr)
	if e != 0 {
		return sErr(e)
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	s, e := g.schedFor(pid)
	if e != 0 {
		return sErr(e)
	}
	reset := s.resetFork
	if keepPolicy {
		policy = int64(s.policy)
	} else {
		if policy < 0 {
			return sErr(lxEINVAL)
		}
		reset = policy&schedResetFork != 0
		policy &^= schedResetFork
	}
	lo, hi, ok := prioRange(int(policy))
	if !ok || prio < lo || prio > hi {
		return sErr(lxEINVAL)
	}
	if hi > 0 && !g.cred.nsCapable(nil, capSysNice) {
		return sErr(lxEPERM)
	}
	s.policy, s.prio, s.resetFork = int(policy), prio, reset
	return 0
}

func (g *dguest) schedGet(pid int, f func(s schedState) int64) int64 {
	if pid < 0 {
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	s, e := g.schedFor(pid)
	if e != 0 {
		return sErr(e)
	}
	return f(*s)
}

func (g *dguest) schedGetparam(pid int, addr uint64) int64 {
	if addr == 0 {
		return sErr(lxEINVAL)
	}
	prio := g.schedGet(pid, func(s schedState) int64 { return int64(s.prio) })
	if prio < 0 {
		return prio
	}
	var b [4]byte
	put32(b[:], uint32(prio))
	if g.writeMem(addr, b[:]) != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

// schedGetaffinity follows the kernel's size rules: the buffer must hold the
// host's CPUs and be a whole number of longs; it returns the bytes written.
func (g *dguest) schedGetaffinity(pid int, size uint64, addr uint64) int64 {
	if r, ok := g.hostGetaffinity(pid, size, addr); ok {
		return r
	}
	if size*8 < uint64(runtime.NumCPU()) || size&7 != 0 {
		return sErr(lxEINVAL)
	}
	if pid < 0 {
		return sErr(lxESRCH) // no such process, where sched_getparam says EINVAL
	}
	fs := g.dfs
	fs.mu.Lock()
	p, e := g.procOf(pid)
	fs.mu.Unlock()
	if e != 0 {
		return sErr(e)
	}
	var b [affinityMaskLen]byte
	put64(b[:], p.cpus.Load())
	if g.writeMem(addr, b[:]) != nil {
		return sErr(lxEFAULT)
	}
	return affinityMaskLen
}

func (g *dguest) schedSetaffinity(pid int, size uint64, addr uint64) int64 {
	if r, ok := g.hostSetaffinity(pid, size, addr); ok {
		return r
	}
	n := min(size, affinityMaskLen)
	b, err := g.readMem(addr, int(n))
	if err != nil {
		return sErr(lxEFAULT)
	}
	var mask uint64
	for i := range b {
		mask |= uint64(b[i]) << (8 * i)
	}
	mask &= hostCPUMask()
	if mask == 0 {
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mu.Lock()
	p, e := g.procOf(pid)
	fs.mu.Unlock()
	if e != 0 {
		return sErr(e)
	}
	p.cpus.Store(mask)
	syncStdio()
	return 0
}

// prioTargets returns the tasks a get/setpriority (which, who) names, as
// Linux's: one task by its pid or tid, every thread of a process group, or
// every thread whose real uid is the user's that g's pid namespace shows. The
// caller holds mu.
func (g *dguest) prioTargets(which, who int) ([]*dguest, lxErrno) {
	var match func(t *dguest) bool
	switch which {
	case prioProcess:
		t, e := g.taskOf(who)
		if e != 0 {
			return nil, e
		}
		return []*dguest{t}, 0
	case prioPgrp:
		pg := g.ps.pgid
		if who != 0 {
			pg = g.ps.ns.globalOf(who)
		}
		match = func(t *dguest) bool { return pg > 0 && t.ps.pgid == pg }
	case prioUser:
		uid := g.cred.ruid
		if who != 0 {
			k, ok := g.cred.userns.kid(uint32(who), false)
			if !ok {
				return nil, lxESRCH
			}
			uid = k
		}
		match = func(t *dguest) bool { return t.cred.ruid == uid && g.dfs.pidInLocked(g.ps.ns, t.pid) != 0 }
	default:
		return nil, lxEINVAL
	}
	var out []*dguest
	for _, d := range g.dfs.procs {
		if t := d.g; t != nil && d.ps != nil && t.ps == d.ps && !d.ps.zombie && match(t) {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, lxESRCH
	}
	return out, 0
}

// getpriority returns 20 - nice of the most favored target, the raw syscall's
// biased form (libc turns it back into a nice value).
func (g *dguest) getpriority(which, who int) int64 {
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	ts, e := g.prioTargets(which, who)
	if e != 0 {
		return sErr(e)
	}
	best := 0
	for _, t := range ts {
		best = max(best, 20-t.schedOf().nice)
	}
	return int64(best)
}

// setpriority sets every target it may, returning the last refusal, as
// Linux's.
func (g *dguest) setpriority(which, who, nice int) int64 {
	nice = max(-20, min(19, nice))
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	ts, e := g.prioTargets(which, who)
	if e != 0 {
		return sErr(e)
	}
	for _, t := range ts {
		if r := g.setOnePrio(t, nice); r != 0 {
			e = r
		}
	}
	if e != 0 {
		return sErr(e)
	}
	return 0
}

// setOnePrio is Linux's set_one_prio: g may renice t when its effective uid is t's real or effective one or it has
// CAP_SYS_NICE over t's user namespace (set_one_prio_perm), lower t's nice
// only within t's RLIMIT_NICE or with CAP_SYS_NICE (can_nice), and only
// when its permitted capabilities cover t's (cap_safe_nice).
func (g *dguest) setOnePrio(t *dguest, nice int) lxErrno {
	me, tc, s := g.cred, t.cred, t.schedOf()
	switch {
	case !is(me.euid, tc.ruid, tc.euid) && !me.nsCapable(tc.userns, capSysNice):
		return lxEPERM
	case nice < s.nice && uint64(20-nice) > t.ps.rlim[rlimitNice].cur && !me.nsCapable(nil, capSysNice):
		return lxEACCES
	case !me.safeNice(tc):
		return lxEPERM
	}
	s.nice = nice
	return 0
}

// safeNice is Linux's cap_safe_nice: c may change the priority of a task
// with credentials t when its permitted capabilities cover t's, or it has
// CAP_SYS_NICE over t's user namespace.
func (c *creds) safeNice(t *creds) bool {
	return t.capPrm&^c.capPrm == 0 || c.nsCapable(t.userns, capSysNice)
}

func init() {
	syscalls[lxPrlimit64] = func(g *dguest, a [6]uint64) int64 {
		return g.prlimit(int(int32(a[0])), uint64(uint32(a[1])), a[2], a[3])
	}
	syscalls[lxGetrlimit] = func(g *dguest, a [6]uint64) int64 { return g.prlimit(0, uint64(uint32(a[0])), 0, a[1]) }
	syscalls[lxSetrlimit] = func(g *dguest, a [6]uint64) int64 { return g.prlimit(0, uint64(uint32(a[0])), a[1], 0) }
	syscalls[lxGetrusage] = func(g *dguest, a [6]uint64) int64 { return g.getrusage(int64(int32(a[0])), a[1]) }
	syscalls[lxTimes] = func(g *dguest, a [6]uint64) int64 { return g.times(a[0]) }
	syscalls[lxGetpriority] = func(g *dguest, a [6]uint64) int64 { return g.getpriority(int(int32(a[0])), int(int32(a[1]))) }
	syscalls[lxSetpriority] = func(g *dguest, a [6]uint64) int64 {
		return g.setpriority(int(int32(a[0])), int(int32(a[1])), int(int32(a[2])))
	}
	syscalls[lxSchedSetscheduler] = func(g *dguest, a [6]uint64) int64 {
		return g.schedSetscheduler(int(int32(a[0])), int64(int32(a[1])), a[2], false)
	}
	syscalls[lxSchedSetparam] = func(g *dguest, a [6]uint64) int64 {
		return g.schedSetscheduler(int(int32(a[0])), 0, a[1], true)
	}
	syscalls[lxSchedGetscheduler] = func(g *dguest, a [6]uint64) int64 {
		return g.schedGet(int(int32(a[0])), func(s schedState) int64 {
			if s.resetFork {
				return int64(s.policy | schedResetFork)
			}
			return int64(s.policy)
		})
	}
	syscalls[lxSchedGetparam] = func(g *dguest, a [6]uint64) int64 { return g.schedGetparam(int(int32(a[0])), a[1]) }
	syscalls[lxSchedGetaffinity] = func(g *dguest, a [6]uint64) int64 {
		return g.schedGetaffinity(int(int32(a[0])), a[1], a[2])
	}
	syscalls[lxSchedSetaffinity] = func(g *dguest, a [6]uint64) int64 {
		return g.schedSetaffinity(int(int32(a[0])), a[1], a[2])
	}
	syscalls[lxSchedGetPriorityMax] = func(g *dguest, a [6]uint64) int64 {
		_, hi, ok := prioRange(int(int32(a[0])))
		if !ok {
			return sErr(lxEINVAL)
		}
		return int64(hi)
	}
	syscalls[lxSchedGetPriorityMin] = func(g *dguest, a [6]uint64) int64 {
		lo, _, ok := prioRange(int(int32(a[0])))
		if !ok {
			return sErr(lxEINVAL)
		}
		return int64(lo)
	}
	syscalls[lxSchedRrGetInterval] = func(g *dguest, a [6]uint64) int64 {
		if r := g.schedGet(int(int32(a[0])), func(schedState) int64 { return 0 }); r < 0 {
			return r
		}
		var b [16]byte
		put64(b[8:], 100_000_000) // 100 ms, the SCHED_RR default timeslice
		if g.writeMem(a[1], b[:]) != nil {
			return sErr(lxEFAULT)
		}
		return 0
	}
}
