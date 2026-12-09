//go:build darwin || linux || windows

package hostfs

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/samyfodil/laboon/core"
)

// tmpObjs are the unnamed files a filesystem made (Tmpfile) that are still
// open.
type tmpObjs struct {
	n  atomic.Int32
	mu sync.Mutex
	m  map[core.NodeID]*tmpObj
}

// tmpObj is one unnamed file. A staged one is a host file named in the root
// under core.TmpfilePrefix, a name no lookup finds, which a host with no
// unnamed files of its own links from and which its link count leaves out;
// the name goes with the file's last open file. linkable is O_TMPFILE's
// I_LINKABLE: set until the first link.
type tmpObj struct {
	staged   bool
	linkable bool
}

func (t *tmpObjs) add(id core.NodeID, o *tmpObj) {
	t.mu.Lock()
	if t.m == nil {
		t.m = map[core.NodeID]*tmpObj{}
	}
	t.m[id] = o
	t.mu.Unlock()
	t.n.Add(1)
}

func (t *tmpObjs) del(id core.NodeID) {
	t.mu.Lock()
	if _, ok := t.m[id]; ok {
		delete(t.m, id)
		t.n.Add(-1)
	}
	t.mu.Unlock()
}

func (t *tmpObjs) get(id core.NodeID) *tmpObj {
	if t.n.Load() == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[id]
}

// nlink leaves the staging name out of a's link count, for the object id.
func (t *tmpObjs) nlink(a *core.Attr, id core.NodeID) {
	if o := t.get(id); o != nil && o.staged && a.Nlink > 0 {
		a.Nlink--
	}
}

// link checks that the object id may be given a name, which an unnamed file
// with none left past its first may not, and returns the call that records
// the link made.
func (t *tmpObjs) link(n *HostNode) (func(), error) {
	o := t.get(n.id)
	if o == nil {
		return func() {}, nil
	}
	if o.staged {
		a, err := n.Stat()
		if err != nil {
			return nil, err
		}
		t.mu.Lock()
		gone := a.Nlink == 0 && !o.linkable
		t.mu.Unlock()
		if gone {
			return nil, core.NotExist("link", n.p)
		}
	}
	return func() {
		t.mu.Lock()
		o.linkable = false
		t.mu.Unlock()
	}, nil
}

var tmpSeq atomic.Uint64

// hiddenAt is whether name in dir is a staging name, which no lookup finds.
func hiddenAt(dir *HostNode, name string) bool {
	return dir.p == "" && strings.HasPrefix(name, core.TmpfilePrefix)
}

// Tmpfile makes a regular file with no name in dir, open read-write: one the
// host makes unnamed where it can, else a staged one.
func (f *HostDirFS) Tmpfile(dir core.Node, spec core.CreateSpec) (core.Node, core.File, error) {
	dn := dir.(*HostNode)
	if dn.kind != core.Dir {
		return nil, nil, syscall.ENOTDIR
	}
	spec.Kind = core.Reg
	if n, nf, err := f.hostTmpfile(dn, spec); !errors.Is(err, errors.ErrUnsupported) {
		return n, nf, err
	}
	root := f.Root().(*HostNode)
	var c core.Node
	var name string
	for {
		name = core.TmpfilePrefix + strconv.FormatUint(tmpSeq.Add(1), 10) + "-" + strconv.Itoa(os.Getpid())
		var err error
		if c, err = f.Create(root, name, spec); err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, nil, err
		}
	}
	n := c.(*HostNode)
	f.tmps.add(n.id, &tmpObj{staged: true, linkable: true})
	nf, err := n.Open(os.O_RDWR)
	if err != nil {
		f.tmps.del(n.id)
		f.remove(root, name, false)
		return nil, nil, err
	}
	f.opens.keep(n.id, func() {
		f.remove(root, name, false)
		f.tmps.del(n.id)
	})
	return n, nf, nil
}
