package sandbox

import (
	"sync"
	"time"
)

// On Windows and macOS, futexes on shared memory (MAP_SHARED mappings, which a
// fork child shares) are served here, keyed by the memory the word is in (the
// Windows view's section, the macOS VM object) and the word's offset in it,
// so waiters in different stubs meet. Private futexes, and futexes on private
// memory, stay in the stub (stub/windows/futex.zig, stub/macos/futex.zig).

// lcFutex takes the call's arguments (uaddr, op, val, timeout|val2, uaddr2,
// val3); the scratch holds the key and offset of uaddr, then of uaddr2 (key 0
// when uaddr2 is not shared memory).
const lcFutex = 0x4c430026

type futexKey struct{ key, off uint64 }

// futexWaiter is a thread waiting on a shared futex: its bitset, and the word
// it waits on, which a requeue changes.
type futexWaiter struct {
	c    chan struct{}
	mask uint32
	k    futexKey
}

type futexTable struct {
	mu      sync.Mutex
	waiters map[futexKey][]*futexWaiter
}

// The futex ops, as shared (not FUTEX_PRIVATE_FLAG) ones.
const (
	futexWait        = 0
	futexWake        = 1
	futexRequeue     = 3
	futexCmpRequeue  = 4
	futexWaitBitset  = 9
	futexWakeBitset  = 10
	futexClockRT     = 256
	futexPrivate     = 128
	futexBitsetMatch = 0xffffffff
)

func (ft *futexTable) serve(dg *dguest, a [6]uint64) int64 {
	sc := dg.scratch()
	k := futexKey{le64(sc), le64(sc[8:])}
	k2 := futexKey{le64(sc[16:]), le64(sc[24:])}
	uaddr, op, val, bits := a[0], a[1], uint32(a[2]), uint32(a[5])
	switch op &^ (futexPrivate | futexClockRT) {
	case futexWait:
		return ft.wait(dg, k, uaddr, val, a[3], false, false, futexBitsetMatch)
	case futexWaitBitset:
		if bits == 0 {
			return sErr(lxEINVAL)
		}
		return ft.wait(dg, k, uaddr, val, a[3], true, op&futexClockRT != 0, bits)
	case futexWake:
		ft.mu.Lock()
		defer ft.mu.Unlock()
		return ft.takeLocked(k, wakeCount(val), futexBitsetMatch, nil)
	case futexWakeBitset:
		if bits == 0 {
			return sErr(lxEINVAL)
		}
		ft.mu.Lock()
		defer ft.mu.Unlock()
		return ft.takeLocked(k, wakeCount(val), bits, nil)
	case futexRequeue, futexCmpRequeue:
		n, m := int32(val), int32(uint32(a[3]))
		if n < 0 || m < 0 || a[4]&3 != 0 {
			return sErr(lxEINVAL)
		}
		if a[4] == 0 {
			return sErr(lxEFAULT)
		}
		ft.mu.Lock()
		defer ft.mu.Unlock()
		if op&^(futexPrivate|futexClockRT) == futexCmpRequeue {
			b, err := dg.readMem(uaddr, 4)
			if err != nil {
				return sErr(lxEFAULT)
			}
			if le32(b) != bits {
				return sErr(lxEAGAIN)
			}
		}
		woke := ft.takeLocked(k, int(n), futexBitsetMatch, nil)
		if k2.key == 0 {
			// uaddr2 is not shared memory, so its waiters are not here: the
			// ones a requeue would move are woken instead, to wait again.
			return woke + ft.takeLocked(k, int(m), futexBitsetMatch, nil)
		}
		return woke + ft.takeLocked(k, int(m), futexBitsetMatch, &k2)
	}
	return sErr(lxENOSYS)
}

// wakeCount is how many a wake of n takes at most: Linux's wake takes one
// before it compares, so 0 or a negative count takes one.
func wakeCount(n uint32) int {
	return max(int(int32(n)), 1)
}

// takeLocked takes up to n waiters on k whose bitset meets mask, in the order
// they came: it wakes them, or moves them to wait on *to. ft.mu held.
func (ft *futexTable) takeLocked(k futexKey, n int, mask uint32, to *futexKey) int64 {
	ws := ft.waiters[k]
	if to != nil && *to == k {
		return int64(min(n, len(ws)))
	}
	took := 0
	kept := ws[:0]
	for _, w := range ws {
		if took == n || w.mask&mask == 0 {
			kept = append(kept, w)
			continue
		}
		took++
		if to == nil {
			close(w.c)
			continue
		}
		w.k = *to
		ft.waiters[*to] = append(ft.waiters[*to], w)
	}
	clear(ws[len(kept):])
	if len(kept) == 0 {
		delete(ft.waiters, k)
	} else {
		ft.waiters[k] = kept
	}
	return int64(took)
}

func (ft *futexTable) wait(dg *dguest, k futexKey, uaddr uint64, val uint32, timeout uint64, absolute, realtime bool, mask uint32) int64 {
	var deadline time.Time
	if timeout != 0 {
		b, err := dg.readMem(timeout, 16)
		if err != nil {
			return sErr(lxEFAULT)
		}
		sec, nsec := int64(le64(b)), int64(le64(b[8:]))
		if sec < 0 || nsec < 0 || nsec >= 1e9 {
			return sErr(lxEINVAL)
		}
		d := time.Duration(sec)*time.Second + time.Duration(nsec)
		if absolute {
			clock := int64(1) // CLOCK_MONOTONIC
			if realtime {
				clock = 0
			}
			d -= clockNow(clock)
		}
		deadline = time.Now().Add(d)
	}
	ft.mu.Lock()
	b, err := dg.readMem(uaddr, 4)
	if err != nil {
		ft.mu.Unlock()
		return sErr(lxEFAULT)
	}
	if le32(b) != val {
		ft.mu.Unlock()
		return sErr(lxEAGAIN)
	}
	w := &futexWaiter{c: make(chan struct{}), mask: mask, k: k}
	me := w.c
	if ft.waiters == nil {
		ft.waiters = map[futexKey][]*futexWaiter{}
	}
	ft.waiters[k] = append(ft.waiters[k], w)
	ft.mu.Unlock()
	leave := func(r int64) int64 {
		ft.mu.Lock()
		defer ft.mu.Unlock()
		select {
		case <-me:
			return 0 // woken as we gave up: take the wake
		default:
		}
		ws := ft.waiters[w.k]
		for i, x := range ws {
			if x == w {
				ft.waiters[w.k] = append(ws[:i:i], ws[i+1:]...)
				break
			}
		}
		if len(ft.waiters[w.k]) == 0 {
			delete(ft.waiters, w.k)
		}
		return r
	}
	var kick chan struct{}
	if t := dg.sigs().thread(dg.pid); t != nil {
		kick = t.kick()
	}
	var timer <-chan time.Time
	if !deadline.IsZero() {
		tm := time.NewTimer(time.Until(deadline))
		defer tm.Stop()
		timer = tm.C
	}
	for {
		// A signal or the stub's end after these checks kicks the thread,
		// and the kick channel holds it.
		if dg.sigIntr() {
			return leave(restartSys)
		}
		if dg.ch.dead() {
			return leave(sErr(lxEINTR))
		}
		select {
		case <-me:
			return 0
		case <-timer:
			return leave(sErr(lxETIMEDOUT))
		case <-kick:
		case <-dg.ch.done:
			return leave(sErr(lxEINTR))
		case <-dg.ch.stop:
			return leave(sErr(lxEINTR))
		}
	}
}
