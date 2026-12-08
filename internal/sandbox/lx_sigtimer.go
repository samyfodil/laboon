//go:build darwin || linux || windows

package sandbox

import (
	"math"
	"runtime"
	"sync"
	"time"
)

// Interval timers (setitimer/getitimer, which alarm uses) and POSIX timers
// (timer_create & co), per process, on Go timers, each expiring by its clock
// as the guest reads it (tclock). On expiry they post their signal through
// the same routing as kill.

const (
	sigevSignal   = 0
	sigevNone     = 1
	sigevThreadID = 4
	timerAbstime  = 1
)

type ptimer struct {
	sr      *sigRun
	p       *sigProc
	id      int
	sig     int // 0: no signal (SIGEV_NONE)
	tid     int // SIGEV_THREAD_ID target
	value   uint64
	code    int32
	clock   tclock
	abs     bool // the setting is absolute, which times a CLOCK_REALTIME one by that clock
	t       *time.Timer
	gen     int
	e       expiry
	sending int // expiries past their gen check, still sending
	idle    *sync.Cond
}

func init() {
	syscalls[lxSetitimer] = sysSetitimer
	syscalls[lxGetitimer] = sysGetitimer
	syscalls[lxTimerCreate] = sysTimerCreate
	syscalls[lxTimerSettime] = sysTimerSettime
	syscalls[lxTimerGettime] = sysTimerGettime
	syscalls[lxTimerGetoverrun] = sysTimerGetoverrun
	syscalls[lxTimerDelete] = sysTimerDelete
}

// disarm stops pt; the caller holds sr.mu.
func (pt *ptimer) disarm() {
	pt.gen++
	if pt.t != nil {
		pt.t.Stop()
		pt.t = nil
	}
	pt.e.next = 0
}

// stop disarms pt and waits until no expiry of an earlier setting is still
// sending its signal, as Linux cancels a timer only once its running expiry
// is done: once setitimer, timer_settime or timer_delete returns, the old
// setting sends nothing. Waiting releases sr.mu, and another thread may arm
// pt meanwhile, so it disarms again after each wait: the setting that waited
// replaces that one, as the later call does on Linux. The caller holds sr.mu.
func (pt *ptimer) stop() {
	pt.disarm()
	for pt.sending > 0 {
		if pt.idle == nil {
			pt.idle = sync.NewCond(&pt.sr.mu)
		}
		pt.idle.Wait()
		pt.disarm()
	}
}

// sent ends an expiry's send; the caller holds sr.mu.
func (pt *ptimer) sent() {
	pt.sending--
	if pt.sending == 0 && pt.idle != nil {
		pt.idle.Broadcast()
	}
}

// arm starts pt to expire d after now (at d on its clock if abs) and then
// every interval (0: once), or disarms it. The caller holds sr.mu.
func (pt *ptimer) arm(now tnow, d, interval time.Duration, abs, disarm bool) {
	pt.stop()
	pt.e.interval = interval
	if pt.code == siTimer {
		pt.sr.sq.Lock()
		delete(pt.p.overrunLast, pt.id)
		pt.sr.sq.Unlock()
	}
	if disarm || !now.ok {
		return
	}
	pt.abs = abs
	pt.e.set(now.on(abs), d, abs)
	gen, clk := pt.gen, pt.clock.timing(abs)
	pt.t = time.AfterFunc(clk.wait(pt.e.next-now.on(abs)), func() { pt.fire(gen, clk) })
}

// remaining is the time to pt's next expiry by now, its clock read before
// the caller took sr.mu.
func (pt *ptimer) remaining(now tnow) time.Duration {
	if !now.ok {
		return 0
	}
	return pt.e.left(now.on(pt.abs))
}

// fire sends pt's signal for the expiries due by its clock, then waits for
// the next; a Go timer that fired before the clock got to it waits again for
// the rest. One timer's expiries are sent one at a time.
func (pt *ptimer) fire(gen int, clk tclock) {
	now, ok := clk.now()
	sr := pt.sr
	sr.mu.Lock()
	defer sr.mu.Unlock()
	if pt.gen != gen || pt.p.dead || sr.closed || !ok {
		return
	}
	if n := pt.e.due(now); n > 0 {
		var th *sigThread
		if pt.tid != 0 {
			th = sr.threads[pt.tid]
		}
		pt.sending++
		sr.bg.Add(1)
		sr.mu.Unlock()
		if pt.sig != 0 && (pt.tid == 0 || th != nil) {
			pt.send(th, n-1)
		}
		sr.mu.Lock()
		sr.bg.Done()
		pt.sent()
		if pt.gen != gen {
			return
		}
	}
	if pt.e.next == 0 {
		pt.t = nil
		return
	}
	pt.t = time.AfterFunc(clk.wait(pt.e.next-now), func() { pt.fire(gen, clk) })
}

// send posts pt's signal for an expiry, missed more having come since the
// last one. While a POSIX timer's own signal is still queued, they count as
// its overruns instead, as on Linux (send_sigqueue).
func (pt *ptimer) send(th *sigThread, missed uint64) {
	sr := pt.sr
	si := sigInfo{code: pt.code, b: pt.value}
	if pt.code == siTimer {
		if sr.addOverrun(pt.p, th, pt.sig, pt.id, missed+1) {
			return
		}
		si.a = uint64(uint32(pt.id)) | min(missed, math.MaxInt32)<<32
	}
	sr.send(pt.p, th, pt.sig, si, nil)
}

// addOverrun adds n to the overrun count of timer id's signal sig if it is
// still queued, and reports whether it is.
func (sr *sigRun) addOverrun(p *sigProc, th *sigThread, sig, id int, n uint64) bool {
	q := &p.q
	if th != nil {
		q = &th.q
	}
	sr.sq.Lock()
	defer sr.sq.Unlock()
	if q.bits&sigBit(sig) == 0 {
		return false
	}
	add := func(si *sigInfo) bool {
		if si.code != siTimer || uint32(si.a) != uint32(id) {
			return false
		}
		si.a = uint64(uint32(id)) | min(si.a>>32+n, math.MaxInt32)<<32
		return true
	}
	if add(&q.info[sig-1]) {
		return true
	}
	for i := range q.rt {
		if q.rt[i].sig == sig && add(&q.rt[i].si) {
			return true
		}
	}
	return false
}

// durSat is sec seconds plus sub nanoseconds, saturated at the longest
// Duration (about 292 years), which stands for never.
func durSat(sec, sub int64) time.Duration {
	if sec > (math.MaxInt64-sub)/int64(time.Second) {
		return math.MaxInt64
	}
	return time.Duration(sec)*time.Second + time.Duration(sub)
}

func readTimeval(b []byte) (time.Duration, bool) {
	sec, usec := int64(le64(b)), int64(le64(b[8:]))
	if sec < 0 || usec < 0 || usec >= 1e6 {
		return 0, false
	}
	return durSat(sec, usec*int64(time.Microsecond)), true
}

func readTimespec(b []byte) (time.Duration, bool) {
	sec, nsec := int64(le64(b)), int64(le64(b[8:]))
	if sec < 0 || nsec < 0 || nsec >= 1e9 {
		return 0, false
	}
	return durSat(sec, nsec), true
}

// putPair writes {interval, value} as two timevals (us = true) or timespecs.
func putPair(interval, value time.Duration, us bool) []byte {
	b := make([]byte, 32)
	for i, d := range []time.Duration{interval, value} {
		sub := int64(d % time.Second)
		if us {
			sub = (sub + 999) / 1000
		}
		put64(b[i*16:], uint64(d/time.Second))
		put64(b[i*16+8:], uint64(sub))
	}
	return b
}

// itimerClock is the clock of interval timer which: CLOCK_MONOTONIC for
// ITIMER_REAL, the process's user time for ITIMER_VIRTUAL and its CPU time
// for ITIMER_PROF.
func (g *dguest) itimerClock(which uint64) tclock {
	if which == 0 {
		return tclock{id: 1}
	}
	ps := g.ps
	return tclock{cpus: runtime.NumCPU(), cpu: func() (time.Duration, bool) {
		user, total := g.procCPU(ps)
		if which == 1 {
			return user, true
		}
		return total, true
	}}
}

// itimer is the calling process's interval timer which; the caller holds
// sr.mu.
func (g *dguest) itimer(which uint64) *ptimer {
	sr := g.sigs()
	p := sr.procs[g.tgid]
	if p == nil {
		return nil
	}
	if p.itimers[which] == nil {
		sig := [3]int{sigALRM, sigVTALRM, sigPROF}[which]
		p.itimers[which] = &ptimer{sr: sr, p: p, sig: sig, code: siKernel, clock: g.itimerClock(which)}
	}
	return p.itimers[which]
}

func sysSetitimer(g *dguest, a [6]uint64) int64 {
	if a[0] > 2 {
		return sErr(lxEINVAL)
	}
	var interval, value time.Duration
	if a[1] != 0 {
		b, err := g.readMem(a[1], 32)
		if err != nil {
			return sErr(lxEFAULT)
		}
		var ok1, ok2 bool
		interval, ok1 = readTimeval(b)
		value, ok2 = readTimeval(b[16:])
		if !ok1 || !ok2 {
			return sErr(lxEINVAL)
		}
	}
	now := g.itimerClock(a[0]).read()
	sr := g.sigs()
	sr.mu.Lock()
	pt := g.itimer(a[0])
	if pt == nil {
		sr.mu.Unlock()
		return sErr(lxESRCH)
	}
	old := putPair(pt.e.interval, pt.remaining(now), true)
	pt.arm(now, value, interval, false, value == 0)
	sr.mu.Unlock()
	if a[2] != 0 {
		if err := g.writeMem(a[2], old); err != nil {
			return sErr(lxEFAULT)
		}
	}
	return 0
}

func sysGetitimer(g *dguest, a [6]uint64) int64 {
	if a[0] > 2 {
		return sErr(lxEINVAL)
	}
	now := g.itimerClock(a[0]).read()
	sr := g.sigs()
	sr.mu.Lock()
	pt := g.itimer(a[0])
	if pt == nil {
		sr.mu.Unlock()
		return sErr(lxESRCH)
	}
	cur := putPair(pt.e.interval, pt.remaining(now), true)
	sr.mu.Unlock()
	if err := g.writeMem(a[1], cur); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

// timerClock is the clock of a POSIX timer on clock id clk that thread g
// creates: one every process reads alike, or a CPU-time clock as
// cpuClockTarget names it (CLOCK_THREAD_CPUTIME_ID is g's).
func (g *dguest) timerClock(clk int32) (tclock, lxErrno) {
	switch clk {
	case 0, 1, 7, 8, 9, 11: // REALTIME, MONOTONIC, BOOTTIME, *_ALARM, TAI
		return tclock{id: int64(clk)}, 0
	}
	if !isCPUClock(clk) {
		return tclock{}, lxEINVAL
	}
	which, t, ps, e := g.cpuClockTarget(clk, false)
	if e != 0 {
		return tclock{}, e
	}
	pick := func(user, total time.Duration) time.Duration {
		if which == cpuclockVirt {
			return user
		}
		return total
	}
	if t != nil {
		return tclock{cpus: 1, cpu: func() (time.Duration, bool) {
			user, total, ok := t.threadCPU()
			return pick(user, total), ok
		}}, 0
	}
	return tclock{cpus: runtime.NumCPU(), cpu: func() (time.Duration, bool) {
		return pick(g.procCPU(ps)), true
	}}, 0
}

func sysTimerCreate(g *dguest, a [6]uint64) int64 {
	clock, e := g.timerClock(int32(a[0]))
	if e != 0 {
		return sErr(e)
	}
	sr := g.sigs()
	pt := &ptimer{sr: sr, sig: sigALRM, code: siTimer, clock: clock}
	notify := int32(sigevSignal)
	valueSet := false
	if a[1] != 0 {
		b, err := g.readMem(a[1], 64)
		if err != nil {
			return sErr(lxEFAULT)
		}
		pt.value, valueSet = le64(b), true
		pt.sig = int(int32(le32(b[8:])))
		notify = int32(le32(b[12:]))
		switch notify {
		case sigevNone:
			pt.sig = 0
		case sigevSignal, sigevThreadID:
			if pt.sig < 1 || pt.sig > 64 {
				return sErr(lxEINVAL)
			}
		default:
			return sErr(lxEINVAL)
		}
		if notify == sigevThreadID {
			pt.tid = int(int32(le32(b[16:])))
			if t := sr.thread(pt.tid); t == nil || t.tgid != g.tgid {
				return sErr(lxEINVAL)
			}
		}
	}
	// Each timer holds a signal queue entry, so RLIMIT_SIGPENDING bounds them,
	// as on Linux.
	g.dfs.mu.Lock()
	limit := min(g.ps.rlim[11].cur, timerMax)
	g.dfs.mu.Unlock()
	sr.mu.Lock()
	p := sr.procs[g.tgid]
	if p == nil {
		sr.mu.Unlock()
		return sErr(lxESRCH)
	}
	if uint64(len(p.timers)) >= limit {
		sr.mu.Unlock()
		return sErr(lxEAGAIN)
	}
	pt.p, pt.id = p, p.nextTimer
	p.nextTimer++
	if !valueSet {
		pt.value = uint64(pt.id)
	}
	p.timers[pt.id] = pt
	sr.mu.Unlock()
	var b [4]byte
	put32(b[:], uint32(pt.id))
	if err := g.writeMem(a[2], b[:]); err != nil {
		g.timerDelete(pt.id)
		return sErr(lxEFAULT)
	}
	return 0
}

// timer returns the calling process's POSIX timer id; the caller holds sr.mu.
func (g *dguest) timer(id uint64) *ptimer {
	if p := g.sigs().procs[g.tgid]; p != nil {
		return p.timers[int(int32(id))]
	}
	return nil
}

// timerNow reads the clock of the calling process's POSIX timer id, and
// returns it with sr.mu held, or nil (and sr.mu not held) if there is no
// such timer.
func (g *dguest) timerNow(id uint64) (*ptimer, tnow) {
	sr := g.sigs()
	sr.mu.Lock()
	pt := g.timer(id)
	sr.mu.Unlock()
	if pt == nil {
		return nil, tnow{}
	}
	now := pt.clock.read()
	sr.mu.Lock()
	if g.timer(id) != pt {
		sr.mu.Unlock()
		return nil, tnow{}
	}
	return pt, now
}

func (g *dguest) timerDelete(id int) bool {
	sr := g.sigs()
	sr.mu.Lock()
	defer sr.mu.Unlock()
	p := sr.procs[g.tgid]
	if p == nil || p.timers[id] == nil {
		return false
	}
	return p.timers[id].remove()
}

// settime re-arms POSIX timer pt, as arm does. It reports false when another
// thread deleted pt while it waited for an expiry's send. The caller holds
// sr.mu.
func (pt *ptimer) settime(now tnow, d, interval time.Duration, abs, disarm bool) bool {
	pt.stop()
	if pt.p.timers[pt.id] != pt {
		return false
	}
	pt.arm(now, d, interval, abs, disarm)
	return true
}

// remove deletes POSIX timer pt. It reports false when another thread deleted
// it first. The caller holds sr.mu.
func (pt *ptimer) remove() bool {
	pt.stop()
	if pt.p.timers[pt.id] != pt {
		return false
	}
	delete(pt.p.timers, pt.id)
	pt.sr.sq.Lock()
	delete(pt.p.overrunLast, pt.id)
	pt.sr.sq.Unlock()
	return true
}

func sysTimerSettime(g *dguest, a [6]uint64) int64 {
	if a[2] == 0 {
		return sErr(lxEINVAL)
	}
	b, err := g.readMem(a[2], 32)
	if err != nil {
		return sErr(lxEFAULT)
	}
	interval, ok1 := readTimespec(b)
	value, ok2 := readTimespec(b[16:])
	if !ok1 || !ok2 {
		return sErr(lxEINVAL)
	}
	sr := g.sigs()
	pt, now := g.timerNow(a[0])
	if pt == nil {
		return sErr(lxEINVAL)
	}
	old := putPair(pt.e.interval, pt.remaining(now), false)
	if !pt.settime(now, value, interval, a[1]&timerAbstime != 0, value == 0) {
		sr.mu.Unlock()
		return sErr(lxEINVAL)
	}
	sr.mu.Unlock()
	if a[3] != 0 {
		if err := g.writeMem(a[3], old); err != nil {
			return sErr(lxEFAULT)
		}
	}
	return 0
}

func sysTimerGettime(g *dguest, a [6]uint64) int64 {
	pt, now := g.timerNow(a[0])
	if pt == nil {
		return sErr(lxEINVAL)
	}
	cur := putPair(pt.e.interval, pt.remaining(now), false)
	g.sigs().mu.Unlock()
	if err := g.writeMem(a[1], cur); err != nil {
		return sErr(lxEFAULT)
	}
	return 0
}

func sysTimerGetoverrun(g *dguest, a [6]uint64) int64 {
	sr := g.sigs()
	sr.mu.Lock()
	defer sr.mu.Unlock()
	pt := g.timer(a[0])
	if pt == nil {
		return sErr(lxEINVAL)
	}
	sr.sq.Lock()
	defer sr.sq.Unlock()
	return int64(pt.p.overrunLast[pt.id])
}

func sysTimerDelete(g *dguest, a [6]uint64) int64 {
	if !g.timerDelete(int(int32(a[0]))) {
		return sErr(lxEINVAL)
	}
	return 0
}
