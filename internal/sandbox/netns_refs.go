//go:build darwin || linux || windows

package sandbox

// A network namespace lives while something holds it, as on Linux: a process
// in it, a socket made in it, or a bind mount of its namespace file. When the
// last holder lets go, its interfaces, routes, rules and published ports go
// with it, so a guest that creates namespaces in a loop does not grow the
// supervisor. The host network, id 0, is never let go.

// netHold takes a hold on network namespace id.
func (fs *dfs) netHold(id int32) {
	if id == 0 {
		return
	}
	fs.netRefMu.Lock()
	if fs.netRefs == nil {
		fs.netRefs = map[int32]int{}
	}
	fs.netRefs[id]++
	fs.netRefMu.Unlock()
}

// netHoldLive takes a hold on network namespace id if it is still live, as
// a namespace found by a walk must be to be held: one whose last holder let
// go has ended, and its id names nothing.
func (fs *dfs) netHoldLive(id int32) bool {
	if id == 0 {
		return true
	}
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	if fs.netRefs[id] <= 0 {
		return false
	}
	fs.netRefs[id]++
	return true
}

// netRelease lets go of a hold on id, ending the namespace with its last one.
func (fs *dfs) netRelease(id int32) {
	if id == 0 {
		return
	}
	fs.netRefMu.Lock()
	fs.netRefs[id]--
	last := fs.netRefs[id] <= 0
	if last {
		delete(fs.netRefs, id)
		delete(fs.netOwner, id)
	}
	fs.netRefMu.Unlock()
	if n := fs.netReady.Load(); last && n != nil {
		n.mu.Lock()
		n.dropNetns(id)
		n.mu.Unlock()
	}
}

// newNetns is a fresh, empty network namespace id, made in user namespace
// owner; the caller holds fs.mu.
func (fs *dfs) newNetns(owner *userNs) int32 {
	id := int32(fs.nextNsID)
	fs.nextNsID++
	if owner != nil {
		fs.netRefMu.Lock()
		if fs.netOwner == nil {
			fs.netOwner = map[int32]*userNs{}
		}
		fs.netOwner[id] = owner
		fs.netRefMu.Unlock()
	}
	return id
}

// netnsOwner is the user namespace network namespace id was made in.
func (fs *dfs) netnsOwner(id int32) *userNs {
	fs.netRefMu.Lock()
	defer fs.netRefMu.Unlock()
	return fs.netOwner[id]
}

// nsHold is a socket's hold on the namespace it was made in.
type nsHold struct {
	fs *dfs
	id int32
}

func (h *nsHold) set(fs *dfs, id int32) {
	fs.netHold(id)
	h.drop()
	h.fs, h.id = fs, id
}

// hold makes h a hold on id, if that namespace is still live.
func (h *nsHold) hold(fs *dfs, id int32) bool {
	if !fs.netHoldLive(id) {
		return false
	}
	h.drop()
	h.fs, h.id = fs, id
	return true
}

func (h *nsHold) drop() {
	if h.fs != nil {
		h.fs.netRelease(h.id)
		h.fs = nil
	}
}

// dropNetns forgets everything namespace id held; the caller holds n.mu.
func (n *dnet) dropNetns(id int32) {
	if m := n.nets[id]; m != nil {
		for _, l := range m.links {
			nlRefund(m.used, linkCost(l))
		}
		nlRefund(m.used, nlRouteCost*len(m.routes))
		delete(n.nets, id)
	}
	if s := n.nftns[id]; s != nil {
		for _, t := range s.tables {
			s.refund(tableCost(t))
		}
		delete(n.nftns, id)
	}
	for ip, ns := range n.ipNetns {
		if ns == id {
			delete(n.ipNetns, ip)
		}
	}
	// A veth pair ends with either of its namespaces, as Linux destroys both
	// ends of a pair whose namespace goes.
	for oid, om := range n.nets {
		kept := om.links[:0]
		for _, l := range om.links {
			if l.kind == "veth" && l.peerNs == id {
				nlRefund(om.used, linkCost(l))
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) != len(om.links) {
			clear(om.links[len(kept):])
			om.links = kept
			if oid != 0 {
				n.syncIPNetns(oid, om)
			}
		}
	}
	n.dropPubs(id)
}
