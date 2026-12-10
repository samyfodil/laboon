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
	schedDeadline   = 6
	schedResetFork  = 0x40000000
	prioProcess     = 0
	prioPgrp        = 1
	prioUser        = 2
	capSysNice      = 23
	affinityMaskLen = 8 // bytes: one long covers the host's CPUs
	rlimitRtprio    = 14

	lxSchedSetattr = 274
	lxSchedGetattr = 275

	schedFlagResetOnFork = 0x01
	schedFlagReclaim     = 0x02
	schedFlagDlOverrun   = 0x04
	schedFlagKeepPolicy  = 0x08
	schedFlagKeepParams  = 0x10
	schedFlagUtilMin     = 0x20
	schedFlagUtilMax     = 0x40
	schedFlagAll         = 0x7f
	schedFlagSugov       = 0x10000000
	schedFlagUtilClamp   = schedFlagUtilMin | schedFlagUtilMax
	schedDLFlags         = schedFlagReclaim | schedFlagDlOverrun | schedFlagSugov

	schedAttrSize0 = 48 // SCHED_ATTR_SIZE_VER0
	schedAttrSize  = 56 // sizeof(struct sched_attr)
	uclampMax      = 1024
)

type schedState struct {
	nice      int
	policy    int
	prio      int
	resetFork bool
	dl        [3]uint64 // SCHED_DEADLINE runtime, deadline, period
	dlFlags   uint64
	util      [2]uint32 // requested utilization clamps (uclamp_req): min, max
	utilSet   [2]bool   // set by the task, not a default
	io        *ioContext
}

// ioContext is Linux's io_context as far as the I/O priority goes: a CLONE_IO
// child shares its creator's, any other has a copy.
type ioContext struct{ prio int }

func hostCPUMask() uint64 {
	n := runtime.NumCPU()
	if n >= 64 {
		return ^uint64(0)
	}
	return uint64(1)<<n - 1
}

func defaultSched() schedState {
	return schedState{util: [2]uint32{0, uclampMax}, io: &ioContext{}}
}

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

// schedTask is a task the sched_* calls name: its scheduling state, its
// credentials and its process's limits.
type schedTask struct {
	s    *schedState
	cred *creds
	rlim *[rlimCount]rlimit
}

// schedFor is task pid in g's pid namespace (0 = the caller); a zombie
// process is its leader. The caller holds dfs.mu.
func (g *dguest) schedFor(pid int) (schedTask, lxErrno) {
	if t, e := g.taskOf(pid); e == 0 {
		return schedTask{t.schedOf(), t.cred, &t.ps.rlim}, 0
	}
	if p := g.dfs.pt[g.ps.ns.globalOf(pid)]; pid > 0 && p != nil {
		return schedTask{&p.sched, &p.cred, &p.rlim}, 0
	}
	return schedTask{}, lxESRCH
}

// forked is the state of a task cloned with flags, as Linux's sched_fork,
// uclamp_fork and copy_io: SCHED_RESET_ON_FORK takes a real-time or deadline
// policy back to SCHED_OTHER at nice 0, else a negative nice to 0, and the
// clamps to their defaults; the I/O context is shared under CLONE_IO.
func (s schedState) forked(flags uint64) schedState {
	if s.resetFork {
		if rtPolicy(s.policy) || s.policy == schedDeadline {
			s.policy, s.prio, s.nice, s.dl, s.dlFlags = schedOther, 0, 0, [3]uint64{}, 0
		} else if s.nice < 0 {
			s.nice = 0
		}
		s.util, s.utilSet = [2]uint32{0, uclampMax}, [2]bool{}
		s.resetFork = false
	}
	if flags&cloneIO == 0 {
		s.io = &ioContext{prio: s.io.prio}
	}
	return s
}

func rtPolicy(p int) bool   { return p == schedFifo || p == schedRR }
func fairPolicy(p int) bool { return p == schedOther || p == schedBatch }

func prioRange(policy int) (lo, hi int, ok bool) {
	switch policy {
	case schedFifo, schedRR:
		return 1, 99, true
	case schedOther, schedBatch, schedIdle, schedDeadline:
		return 0, 0, true
	}
	return 0, 0, false
}

// schedAttr is Linux's struct sched_attr; policy -1 keeps the task's
// (SETPARAM_POLICY).
type schedAttr struct {
	policy int
	flags  uint64
	nice   int
	prio   uint32
	dl     [3]uint64
	util   [2]uint32
}

func (g *dguest) readParam(addr uint64) (uint32, lxErrno) {
	b, err := g.readMem(addr, 4)
	if err != nil {
		return 0, lxEFAULT
	}
	return le32(b), 0
}

// schedSetscheduler is sched_setscheduler, or sched_setparam (policy -1), as
// Linux's do_sched_setscheduler and _sched_setscheduler: the target's nice
// stays, and SCHED_RESET_ON_FORK in the policy is the flag.
func (g *dguest) schedSetscheduler(pid int, policy int, paramAddr uint64) int64 {
	if paramAddr == 0 || pid < 0 {
		return sErr(lxEINVAL)
	}
	prio, e := g.readParam(paramAddr)
	if e != 0 {
		return sErr(e)
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	t, e := g.schedFor(pid)
	if e != 0 {
		return sErr(e)
	}
	a := schedAttr{policy: policy, prio: prio, nice: t.s.nice}
	if policy >= 0 && policy&schedResetFork != 0 {
		a.flags, a.policy = schedFlagResetOnFork, policy&^schedResetFork
	}
	return sErr(g.setSched(t, a))
}

// setSched is Linux's __sched_setscheduler for a user's call: a's own
// checks, then user_check_sched_setscheduler's (which CAP_SYS_NICE
// overrides) and cap_safe_nice's, then the change. The caller holds dfs.mu.
func (g *dguest) setSched(t schedTask, a schedAttr) lxErrno {
	s := t.s
	policy, reset := a.policy, a.flags&schedFlagResetOnFork != 0
	if policy < 0 {
		policy, reset = s.policy, s.resetFork
	} else if _, _, ok := prioRange(policy); !ok {
		return lxEINVAL
	}
	if a.flags&^(schedFlagAll|schedFlagSugov) != 0 || a.prio > 99 {
		return lxEINVAL
	}
	if policy == schedDeadline && !checkDL(a) || rtPolicy(policy) != (a.prio != 0) {
		return lxEINVAL
	}
	if !g.cred.nsCapable(nil, capSysNice) && !g.schedAllowed(t, a, policy, reset) {
		return lxEPERM
	}
	if a.flags&schedFlagSugov != 0 {
		return lxEINVAL
	}
	if !g.cred.safeNice(t.cred) {
		return lxEPERM
	}
	if a.flags&schedFlagUtilClamp != 0 && !s.uclampValid(a) {
		return lxEINVAL
	}
	s.resetFork = reset
	if policy == s.policy && a.flags&schedFlagUtilClamp == 0 &&
		!(fairPolicy(policy) && a.nice != s.nice) &&
		!(rtPolicy(policy) && int(a.prio) != s.prio) &&
		!(policy == schedDeadline && (a.dl != s.dl || a.flags&schedDLFlags != s.dlFlags)) {
		return 0
	}
	if a.flags&schedFlagKeepParams == 0 {
		s.policy = policy
		switch {
		case policy == schedDeadline:
			s.dl, s.dlFlags = a.dl, a.flags&schedDLFlags
			if s.dl[2] == 0 {
				s.dl[2] = s.dl[1]
			}
		case fairPolicy(policy):
			s.nice = a.nice
		}
		s.prio = int(a.prio)
	}
	s.setUclamp(a)
	return 0
}

// schedAllowed is Linux's user_check_sched_setscheduler short of the
// CAP_SYS_NICE that overrides it: a nice or real-time priority within the
// target's RLIMIT_NICE and RLIMIT_RTPRIO, no SCHED_DEADLINE, SCHED_IDLE
// left only as RLIMIT_NICE would allow its nice, a target g's effective uid
// owns (check_same_owner), and SCHED_RESET_ON_FORK kept.
func (g *dguest) schedAllowed(t schedTask, a schedAttr, policy int, reset bool) bool {
	s := t.s
	rtprio := t.rlim[rlimitRtprio].cur
	niceOK := func(nice int) bool { return uint64(20-nice) <= t.rlim[rlimitNice].cur }
	switch {
	case fairPolicy(policy) && a.nice < s.nice && !niceOK(a.nice):
	case rtPolicy(policy) && policy != s.policy && rtprio == 0:
	case rtPolicy(policy) && int(a.prio) > s.prio && uint64(a.prio) > rtprio:
	case policy == schedDeadline:
	case s.policy == schedIdle && policy != schedIdle && !niceOK(s.nice):
	case !is(g.cred.euid, t.cred.euid, t.cred.ruid):
	case s.resetFork && !reset:
	default:
		return true
	}
	return false
}

// checkDL is Linux's __checkparam_dl: runtime <= deadline <= period (the
// deadline when 0), the runtime at least 1024 ns, the period between the
// default sched_deadline_period_min_us and _max_us.
func checkDL(a schedAttr) bool {
	if a.flags&schedFlagSugov != 0 {
		return true
	}
	runtime, deadline, period := a.dl[0], a.dl[1], a.dl[2]
	if deadline == 0 || runtime < 1<<10 || deadline&(1<<63) != 0 || period&(1<<63) != 0 {
		return false
	}
	if period == 0 {
		period = deadline
	}
	return period >= deadline && deadline >= runtime && period >= 100_000 && period <= (1<<22)*1000
}

// uclampValid is Linux's uclamp_validate: each clamp given is at most 1024,
// or -1 for its default, and the minimum is not above the maximum.
func (s *schedState) uclampValid(a schedAttr) bool {
	lo, hi := int64(s.util[0]), int64(s.util[1])
	if a.flags&schedFlagUtilMin != 0 {
		lo = int64(int32(a.util[0]))
		if lo+1 > uclampMax+1 || lo < -1 {
			return false
		}
	}
	if a.flags&schedFlagUtilMax != 0 {
		hi = int64(int32(a.util[1]))
		if hi+1 > uclampMax+1 || hi < -1 {
			return false
		}
	}
	return lo == -1 || hi == -1 || lo <= hi
}

// setUclamp is Linux's __setscheduler_uclamp: a clamp the task did not set,
// or one set to -1, takes its default (a real-time or deadline task's minimum
// is 1024), then a's given ones apply.
func (s *schedState) setUclamp(a schedAttr) {
	rt := rtPolicy(s.policy) || s.policy == schedDeadline
	flag := [2]uint64{schedFlagUtilMin, schedFlagUtilMax}
	for id := range 2 {
		given := a.flags&flag[id] != 0
		if a.flags&schedFlagUtilClamp == 0 && !s.utilSet[id] || given && a.util[id] == ^uint32(0) {
			s.util[id], s.utilSet[id] = uint32(uclampMax*id), false
			if rt && id == 0 {
				s.util[id] = uclampMax
			}
		}
		if given && a.util[id] != ^uint32(0) {
			s.util[id], s.utilSet[id] = a.util[id], true
		}
	}
}

// params fills a with s's parameters as Linux's get_params: a deadline
// task's, a real-time one's priority, anyone else's nice.
func (s *schedState) params(a *schedAttr) {
	switch {
	case s.policy == schedDeadline:
		a.prio, a.dl = uint32(s.prio), s.dl
		a.flags = a.flags&^schedDLFlags | s.dlFlags
	case rtPolicy(s.policy):
		a.prio = uint32(s.prio)
	default:
		a.nice = s.nice
	}
}

// schedSetattr is sched_setattr, as Linux's: the attribute's size rules
// (sched_copy_attr), then SCHED_FLAG_KEEP_POLICY and _KEEP_PARAMS take the
// target's own.
func (g *dguest) schedSetattr(pid int, addr uint64, flags uint32) int64 {
	if addr == 0 || pid < 0 || flags != 0 {
		return sErr(lxEINVAL)
	}
	a, e := g.readSchedAttr(addr)
	if e != 0 {
		return sErr(e)
	}
	if a.policy < 0 {
		return sErr(lxEINVAL)
	}
	if a.flags&schedFlagKeepPolicy != 0 {
		a.policy = -1
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	t, e := g.schedFor(pid)
	if e != 0 {
		return sErr(e)
	}
	if a.flags&schedFlagKeepParams != 0 {
		t.s.params(&a)
	}
	return sErr(g.setSched(t, a))
}

// readSchedAttr reads a struct sched_attr as Linux's sched_copy_attr: a size
// of 0 is the first version's, one outside [48, 4096] or with nonzero bytes
// past the kernel's struct is E2BIG (the kernel's size written back), the
// clamps need the second version, and the nice is clamped to [-20, 19].
func (g *dguest) readSchedAttr(addr uint64) (schedAttr, lxErrno) {
	b, err := g.readMem(addr, 4)
	if err != nil {
		return schedAttr{}, lxEFAULT
	}
	size := int(le32(b))
	if size == 0 {
		size = schedAttrSize0
	}
	tooBig := func() (schedAttr, lxErrno) {
		var w [4]byte
		put32(w[:], schedAttrSize)
		if g.writeMem(addr, w[:]) != nil {
			return schedAttr{}, lxEFAULT
		}
		return schedAttr{}, lxE2BIG
	}
	if size < schedAttrSize0 || size > 4096 {
		return tooBig()
	}
	b, err = g.readMem(addr, size)
	if err != nil {
		return schedAttr{}, lxEFAULT
	}
	for _, c := range b[min(size, schedAttrSize):] {
		if c != 0 {
			return tooBig()
		}
	}
	var k [schedAttrSize]byte
	copy(k[:], b)
	a := schedAttr{
		policy: int(int32(le32(k[4:]))),
		flags:  le64(k[8:]),
		nice:   max(-20, min(19, int(int32(le32(k[16:]))))),
		prio:   le32(k[20:]),
		dl:     [3]uint64{le64(k[24:]), le64(k[32:]), le64(k[40:])},
		util:   [2]uint32{le32(k[48:]), le32(k[52:])},
	}
	if a.flags&schedFlagUtilClamp != 0 && size < schedAttrSize {
		return schedAttr{}, lxEINVAL
	}
	return a, 0
}

// schedGetattr is sched_getattr: the policy, SCHED_FLAG_RESET_ON_FORK, the
// parameters get_params reports and the clamps, written in the caller's size
// up to the kernel's, which the size field then holds.
func (g *dguest) schedGetattr(pid int, addr uint64, usize, flags uint32) int64 {
	if addr == 0 || pid < 0 || usize > 4096 || usize < schedAttrSize0 || flags != 0 {
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mu.Lock()
	t, e := g.schedFor(pid)
	if e != 0 {
		fs.mu.Unlock()
		return sErr(e)
	}
	s := *t.s
	fs.mu.Unlock()
	a := schedAttr{policy: s.policy}
	if s.resetFork {
		a.flags = schedFlagResetOnFork
	}
	s.params(&a)
	a.flags &= schedFlagAll
	n := min(int(usize), schedAttrSize)
	var k [schedAttrSize]byte
	put32(k[0:], uint32(n))
	put32(k[4:], uint32(a.policy))
	put64(k[8:], a.flags)
	put32(k[16:], uint32(int32(a.nice)))
	put32(k[20:], a.prio)
	put64(k[24:], a.dl[0])
	put64(k[32:], a.dl[1])
	put64(k[40:], a.dl[2])
	put32(k[48:], s.util[0])
	put32(k[52:], s.util[1])
	if g.writeMem(addr, k[:n]) != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

func (g *dguest) schedGet(pid int, f func(s schedState) int64) int64 {
	if pid < 0 {
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	t, e := g.schedFor(pid)
	if e != 0 {
		return sErr(e)
	}
	return f(*t.s)
}

func (g *dguest) schedGetparam(pid int, addr uint64) int64 {
	if addr == 0 {
		return sErr(lxEINVAL)
	}
	prio := g.schedGet(pid, func(s schedState) int64 {
		if rtPolicy(s.policy) {
			return int64(s.prio)
		}
		return 0
	})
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
		if int32(a[1]) < 0 {
			return sErr(lxEINVAL)
		}
		return g.schedSetscheduler(int(int32(a[0])), int(int32(a[1])), a[2])
	}
	syscalls[lxSchedSetparam] = func(g *dguest, a [6]uint64) int64 { return g.schedSetscheduler(int(int32(a[0])), -1, a[1]) }
	syscalls[lxSchedSetattr] = func(g *dguest, a [6]uint64) int64 {
		return g.schedSetattr(int(int32(a[0])), a[1], uint32(a[2]))
	}
	syscalls[lxSchedGetattr] = func(g *dguest, a [6]uint64) int64 {
		return g.schedGetattr(int(int32(a[0])), a[1], uint32(a[2]), uint32(a[3]))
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
