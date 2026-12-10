//go:build darwin || linux || windows

package sandbox

import (
	"strings"
	"sync"
)

// ioprio_set/ioprio_get, syslog (klogctl), sethostname/setdomainname, and
// setting the clock, which a sandbox without CAP_SYS_TIME may not.

const (
	lxIoprioSet     = 30
	lxIoprioGet     = 31
	lxSyslog        = 116
	lxSethostname   = 161
	lxSetdomainname = 162
	lxSettimeofday  = 170
	lxClockSettime  = 112

	ioprioClassNone = 0
	ioprioClassRT   = 1
	ioprioClassBE   = 2
	ioprioClassIdle = 3

	capSysAdmin = 21

	syslogClose      = 0
	syslogOpen       = 1
	syslogReadAll    = 3
	syslogConsoleLvl = 8
	syslogSizeUnread = 9
	syslogSizeBuffer = 10
	syslogBufLen     = 1 << 17

	utsLen = 64
)

// utsState is the sandbox's UTS namespace: the node and domain names that
// uname and /proc/sys/kernel/{hostname,domainname} report.
type utsState struct {
	mu           sync.Mutex
	node, domain string
	id           int     // 0 is the run's; a CLONE_NEWUTS copy's namespace id
	owner        *userNs // the user namespace it was made in, whose CAP_SYS_ADMIN changing it needs
}

func (u *utsState) get() (node, domain string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	node, domain = u.node, u.domain
	if node == "" {
		node = utsNodename
	}
	if domain == "" {
		domain = utsDomain
	}
	return node, domain
}

func (u *utsState) set(domain bool, name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if domain {
		u.domain = name
	} else {
		u.node = name
	}
}

// userns is the user namespace u was made in.
func (u *utsState) userns() *userNs {
	if u == nil {
		return nil
	}
	return u.owner
}

// clone copies the names into a private UTS namespace numbered id, made in
// user namespace owner, for unshare/clone CLONE_NEWUTS.
func (u *utsState) clone(id int, owner *userNs) *utsState {
	u.mu.Lock()
	defer u.mu.Unlock()
	return &utsState{node: u.node, domain: u.domain, id: id, owner: owner}
}

// utsNS is the task's UTS namespace, the run's shared one until it entered a
// private namespace with CLONE_NEWUTS.
func (g *dguest) utsNS() *utsState {
	return g.namespaces().uts
}

func init() {
	syscalls[lxIoprioSet] = func(g *dguest, a [6]uint64) int64 {
		return g.ioprioSet(int(int32(a[0])), int(int32(a[1])), int(int32(a[2])))
	}
	syscalls[lxIoprioGet] = func(g *dguest, a [6]uint64) int64 { return g.ioprioGet(int(int32(a[0])), int(int32(a[1]))) }
	syscalls[lxSyslog] = func(g *dguest, a [6]uint64) int64 { return g.syslog(int(int32(a[0])), a[1], int64(int32(a[2]))) }
	syscalls[lxSethostname] = func(g *dguest, a [6]uint64) int64 { return g.setUTS(false, a[0], int64(int32(a[1]))) }
	syscalls[lxSetdomainname] = func(g *dguest, a [6]uint64) int64 { return g.setUTS(true, a[0], int64(int32(a[1]))) }
	syscalls[lxSettimeofday] = func(g *dguest, a [6]uint64) int64 { return sErr(lxEPERM) }
	syscalls[lxClockSettime] = func(g *dguest, a [6]uint64) int64 { return sErr(lxEPERM) }
}

// ioprio's IOPRIO_WHO_* are get/setpriority's PRIO_* plus one.
func (g *dguest) ioprioSet(which, who, prio int) int64 {
	class, level := prio>>13, prio&0x1fff
	switch class {
	case ioprioClassRT:
		if !g.cred.nsCapable(nil, capSysNice) && !g.cred.nsCapable(nil, capSysAdmin) {
			return sErr(lxEPERM)
		}
		fallthrough
	case ioprioClassBE:
		if level&7 != level {
			return sErr(lxEINVAL)
		}
	case ioprioClassIdle:
	case ioprioClassNone:
		if level != 0 {
			return sErr(lxEINVAL)
		}
	default:
		return sErr(lxEINVAL)
	}
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	ts, e := g.prioTargets(which-1, who)
	if e != 0 {
		return sErr(e)
	}
	for _, t := range ts {
		if e := g.setTaskIoprio(t, prio); e != 0 {
			return sErr(e)
		}
	}
	return 0
}

// setTaskIoprio is Linux's set_task_ioprio: t's real uid must be g's real
// or effective one, or g have CAP_SYS_NICE, and g's permitted capabilities
// must cover t's (cap_safe_nice).
func (g *dguest) setTaskIoprio(t *dguest, prio int) lxErrno {
	me, tc := g.cred, t.cred
	if !is(tc.ruid, me.euid, me.ruid) && !me.nsCapable(nil, capSysNice) || !me.safeNice(tc) {
		return lxEPERM
	}
	t.schedOf().io.prio = prio
	return 0
}

// ioprioGet reports a task's I/O priority as set, 0 for none; for a group or
// a user, the highest priority among the targets (lowest class, then lowest
// level), an unset one following the task's scheduling, as Linux's.
func (g *dguest) ioprioGet(which, who int) int64 {
	fs := g.dfs
	fs.mu.Lock()
	defer fs.mu.Unlock()
	ts, e := g.prioTargets(which-1, who)
	if e != 0 {
		return sErr(e)
	}
	if which-1 == prioProcess {
		return int64(ts[0].schedOf().io.prio)
	}
	best := -1
	for _, t := range ts {
		if p := t.schedOf().ioprioOf(); best < 0 || p < best {
			best = p
		}
	}
	return int64(best)
}

// ioprioOf is the I/O priority the task with s has, as Linux's
// __get_task_ioprio: one it set, else its scheduling's, the class by its
// policy and the level by its nice value.
func (s *schedState) ioprioOf() int {
	if s.io.prio>>13 != ioprioClassNone {
		return s.io.prio
	}
	class := ioprioClassBE
	switch s.policy {
	case schedIdle:
		class = ioprioClassIdle
	case schedFifo, schedRR, schedDeadline:
		class = ioprioClassRT
	}
	return class<<13 | (s.nice+20)/5
}

// syslog is the kernel log of a container without CAP_SYSLOG: the log can be
// read (it is empty) and sized, everything else is EPERM.
func (g *dguest) syslog(typ int, buf uint64, n int64) int64 {
	switch typ {
	case syslogClose, syslogOpen:
		return 0
	case syslogReadAll:
		if buf == 0 || n < 0 {
			return sErr(lxEINVAL)
		}
		return 0
	case syslogSizeBuffer:
		return syslogBufLen
	case 2, 4, 5, 6, 7, syslogConsoleLvl, syslogSizeUnread:
		return sErr(lxEPERM)
	}
	return sErr(lxEINVAL)
}

func (g *dguest) setUTS(domain bool, addr uint64, n int64) int64 {
	uts := g.utsNS()
	g.dfs.mu.Lock()
	ok := g.cred.nsCapable(uts.userns(), capSysAdmin)
	g.dfs.mu.Unlock()
	if !ok {
		return sErr(lxEPERM)
	}
	if n < 0 || n > utsLen {
		return sErr(lxEINVAL)
	}
	b, err := g.readMem(addr, int(n))
	if err != nil {
		return sErr(lxEFAULT)
	}
	name := string(b)
	if i := strings.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	g.utsNS().set(domain, name)
	return 0
}

// utsFile is /proc/sys/kernel/hostname or domainname: it reads the name of
// the reader's UTS namespace and a write sets the writer's, up to the first
// newline. A sysctl of the initial namespace's table, it is the global
// root's: a write open and a write by any other euid are refused, and no
// capability counts (sysctl_perm).
func utsFile(domain bool) *pnode {
	byRoot := func(g *dguest) bool {
		g.dfs.mu.Lock()
		defer g.dfs.mu.Unlock()
		return g.cred.euid == 0
	}
	return &pnode{kind: pFile, perm: 0o644, write: true,
		mayOpen: func(o *dguest, write bool) lxErrno {
			if write && !byRoot(o) {
				return lxEACCES
			}
			return 0
		},
		gen: func(r *dguest) []byte {
			node, dom := r.utsNS().get()
			if domain {
				return []byte(dom + "\n")
			}
			return []byte(node + "\n")
		},
		put: func(w *dguest, _ *opener, b []byte) lxErrno {
			if !byRoot(w) {
				return lxEPERM
			}
			name, _, _ := strings.Cut(string(b), "\n")
			if len(name) > utsLen {
				return lxEINVAL
			}
			w.utsNS().set(domain, name)
			return 0
		}}
}
