package hostfs

import (
	"sync"

	"github.com/samyfodil/laboon/core"
)

// A non-directory darwin keeps no descriptor of is acted on by its name,
// checked to reach it (withName); a change of what a name in a directory
// reaches (unlink, rename) waits for such an act in that directory to end,
// and the act for the change, as Linux's directory inode lock orders them.
// The directory is known by its identity, so every handle of it, in any
// backend, takes the same lock. A rename or unlink made outside laboon is
// not ordered.

type dirLock struct {
	sync.RWMutex
	n int
}

var dirLocks struct {
	mu sync.Mutex
	m  map[core.NodeID]*dirLock
}

// dirLockWaitHook, set only by tests, runs when a change of a name has to
// wait for an act.
var dirLockWaitHook func()

func takeDirLock(id core.NodeID) *dirLock {
	dirLocks.mu.Lock()
	defer dirLocks.mu.Unlock()
	if dirLocks.m == nil {
		dirLocks.m = map[core.NodeID]*dirLock{}
	}
	l := dirLocks.m[id]
	if l == nil {
		l = &dirLock{}
		dirLocks.m[id] = l
	}
	l.n++
	return l
}

func dropDirLock(id core.NodeID, l *dirLock) {
	dirLocks.mu.Lock()
	defer dirLocks.mu.Unlock()
	if l.n--; l.n == 0 {
		delete(dirLocks.m, id)
	}
}

// actIn holds directory id's names still while an act by name runs.
func actIn(id core.NodeID) func() {
	l := takeDirLock(id)
	l.RLock()
	return func() {
		l.RUnlock()
		dropDirLock(id, l)
	}
}

// changeIn holds acts by name off the directories ids while a change of
// their names runs.
func changeIn(ids ...core.NodeID) func() {
	if len(ids) == 2 && ids[0] == ids[1] {
		ids = ids[:1]
	}
	if len(ids) == 2 && (ids[1].Dev < ids[0].Dev || ids[1].Dev == ids[0].Dev && ids[1].Ino < ids[0].Ino) {
		ids[0], ids[1] = ids[1], ids[0]
	}
	ls := make([]*dirLock, len(ids))
	for i, id := range ids {
		l := takeDirLock(id)
		if !l.TryLock() {
			if dirLockWaitHook != nil {
				dirLockWaitHook()
			}
			l.Lock()
		}
		ls[i] = l
	}
	return func() {
		for i := len(ls) - 1; i >= 0; i-- {
			ls[i].Unlock()
			dropDirLock(ids[i], ls[i])
		}
	}
}
